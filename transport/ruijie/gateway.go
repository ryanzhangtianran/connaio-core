// Package ruijie implements the Ruijie RG-SSLVPN 2.5.0 protocol: HTTPS portal
// authentication, DTLS 1.2 tunnel with HMAC-SHA1 cookie verification, reliable
// control TLV negotiation, LZO1X packet compression, and IPv4 packet framing.
package ruijie

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// TCPDialer opens a TCP connection to the gateway portal on the physical network.
type TCPDialer func(ctx context.Context, addr string) (net.Conn, error)

// UDPDialer opens a local UDP socket bound for the DTLS tunnel endpoint.
type UDPDialer func(ctx context.Context, endpoint netip.AddrPort) (net.PacketConn, error)

const (
	requestTimeout   = 20 * time.Second
	maxResponseBytes = 2 << 20
	clientUserAgent  = "RG-SSLVPN/2.5.0"
)

// ErrSessionEnded indicates the gateway explicitly closed the session (e.g.
// idle timeout or another login on the same account).
var ErrSessionEnded = errors.New("the gateway ended the session")

// RefusedError indicates a login rejection that will not recover on its own
// (bad username/password, unsupported MFA, or unsupported protocol version).
type RefusedError struct{ Msg string }

func (e *RefusedError) Error() string { return e.Msg }

func refused(msg string) error { return &RefusedError{Msg: msg} }

// GatewayOption configures a Ruijie SSL VPN gateway client.
type GatewayOption struct {
	Host           string
	Port           int
	Realm          string
	HardwareID     string
	SkipCertVerify bool
	DialTCP        TCPDialer
	ListenUDP      UDPDialer
}

// AuthResult is returned by Gateway.Login on success.
type AuthResult struct {
	Params            TunnelParams
	ExtendedHeartbeat bool
	Features          uint64
}

// Gateway manages HTTPS portal authentication and logout against a Ruijie SSL VPN server.
type Gateway struct {
	opt       GatewayOption
	origin    *url.URL
	client    *http.Client
	loggedIn  bool
}

// NewGateway creates a Gateway ready for Login and DTLS tunnel setup.
func NewGateway(opt GatewayOption) (*Gateway, error) {
	if opt.Host == "" {
		return nil, errors.New("ruijie: host is required")
	}
	if opt.Port == 0 {
		opt.Port = 443
	}
	if opt.Realm == "" {
		opt.Realm = "user"
	}
	if opt.DialTCP == nil {
		d := &net.Dialer{Timeout: requestTimeout}
		opt.DialTCP = func(ctx context.Context, addr string) (net.Conn, error) {
			return d.DialContext(ctx, "tcp", addr)
		}
	}
	if opt.ListenUDP == nil {
		opt.ListenUDP = func(ctx context.Context, endpoint netip.AddrPort) (net.PacketConn, error) {
			network, bind := "udp4", "0.0.0.0:0"
			if endpoint.Addr().Is6() {
				network, bind = "udp6", "[::]:0"
			}
			var lc net.ListenConfig
			return lc.ListenPacket(ctx, network, bind)
		}
	}

	authority := opt.Host
	if opt.Port != 443 {
		authority = net.JoinHostPort(opt.Host, strconv.Itoa(opt.Port))
	}
	origin := &url.URL{Scheme: "https", Host: authority}

	jar, _ := cookiejar.New(nil)
	jar.SetCookies(origin, []*http.Cookie{
		{Name: "c_funcset1", Value: "127", Path: "/", Secure: true},
		{Name: "c_version", Value: "2.5.0", Path: "/", Secure: true},
		{Name: "c_osinfo", Value: "Windows", Path: "/", Secure: true},
	})

	tr := &http.Transport{
		Proxy:             nil,
		ForceAttemptHTTP2: false,
		// Some Ruijie gateways emit trailing gzip/chunk bytes after HTTP responses;
		// keep auth/logout requests on separate short-lived connections.
		DisableKeepAlives:     true,
		TLSHandshakeTimeout:   requestTimeout,
		ResponseHeaderTimeout: requestTimeout,
		TLSClientConfig: &tls.Config{
			MinVersion:         tls.VersionTLS12,
			ServerName:         opt.Host,
			InsecureSkipVerify: opt.SkipCertVerify,
		},
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			return opt.DialTCP(ctx, addr)
		},
	}

	client := &http.Client{
		Transport: tr,
		Jar:       jar,
		Timeout:   requestTimeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return errors.New("too many redirects")
			}
			if req.URL.Scheme != origin.Scheme || !strings.EqualFold(req.URL.Host, origin.Host) {
				return errors.New("redirected outside gateway origin")
			}
			return nil
		},
	}

	return &Gateway{opt: opt, origin: origin, client: client}, nil
}

// Login negotiates gateway capabilities via GET / and authenticates with
// username and password, returning the parsed DTLS tunnel parameters.
func (g *Gateway) Login(ctx context.Context, username, password string) (*AuthResult, error) {
	if username == "" || password == "" {
		return nil, refused("username and password are required")
	}

	if _, _, err := g.doRequest(ctx, http.MethodGet, "/", "", nil); err != nil {
		return nil, fmt.Errorf("capability negotiation: %w", err)
	}

	features, err := g.parseFeatures()
	if err != nil {
		return nil, err
	}

	var (
		path        string
		contentType string
		payload     []byte
	)
	if features&0x01 != 0 {
		path = "/sslvpn/action/loginv2"
		contentType = "application/json"
		sid := g.cookieValue("rjsslvpnSID")
		if sid == "" {
			return nil, errors.New("gateway omitted rjsslvpnSID cookie for loginv2")
		}
		encPwd, err := encryptCredential([]byte(password))
		if err != nil {
			return nil, err
		}
		credJSON, err := json.Marshal(map[string]string{
			"uname":  username,
			"passwd": password,
			"sid":    sid,
		})
		if err != nil {
			return nil, err
		}
		encPasswd2, err := encryptCredential(credJSON)
		if err != nil {
			return nil, err
		}
		payload, err = json.Marshal(map[string]any{
			"uname":         username,
			"pwd":           encPwd,
			"passwd2":       encPasswd2,
			"terminal":      "win",
			"realm":         g.opt.Realm,
			"hidDesc":       "",
			"verifycode":    "6",
			"updateSession": true,
			"hid":           g.opt.HardwareID,
		})
		if err != nil {
			return nil, err
		}
	} else {
		path = "/sslvpn/action/login"
		contentType = "application/x-www-form-urlencoded"
		pwdVal := password
		if features&0x10 != 0 {
			path = "/sslvpn/action/loginSec"
			pwdVal, err = encryptCredential([]byte(password))
			if err != nil {
				return nil, err
			}
		}
		form := url.Values{
			"realm":      {g.opt.Realm},
			"username":   {username},
			"password":   {pwdVal},
			"verifycode": {"6"},
			"terminal":   {"win"},
		}
		payload = []byte(form.Encode())
	}

	body, finalURL, err := g.doRequest(ctx, http.MethodPost, path, contentType, payload)
	if err != nil {
		return nil, fmt.Errorf("login request: %w", err)
	}

	var encodedParam string
	switch {
	case features&0x01 != 0:
		encodedParam, err = parseLoginJSON(body)
		if err != nil {
			return nil, err
		}
	case isLegacyLoginOK(body, finalURL):
		nonce, err := randomNonce7()
		if err != nil {
			return nil, err
		}
		paramBody, _, err := g.doRequest(ctx, http.MethodGet, "/sslvpn/action/getIPAccessParam?arg="+nonce, "", nil)
		if err != nil {
			return nil, fmt.Errorf("fetch iptunParam: %w", err)
		}
		encodedParam = strings.TrimSpace(string(paramBody))
	case len(bytes.TrimSpace(body)) > 0 && bytes.TrimSpace(body)[0] == '{':
		encodedParam, err = parseLoginJSON(body)
		if err != nil {
			return nil, err
		}
	default:
		if code, ok := extractLegacyCode(body, finalURL); ok {
			return nil, authCodeError(code)
		}
		return nil, errors.New("unrecognized gateway login response")
	}

	rawParam, err := base64.StdEncoding.DecodeString(encodedParam)
	if err != nil || len(rawParam) == 0 {
		return nil, errors.New("gateway returned invalid base64 iptunParam")
	}
	params, err := ParseParams(rawParam)
	if err != nil {
		return nil, fmt.Errorf("parse iptunParam: %w", err)
	}

	g.loggedIn = true
	return &AuthResult{
		Params:            params,
		ExtendedHeartbeat: features&0x08 != 0,
		Features:          features,
	}, nil
}

// Logout terminates the gateway portal session (best effort, bounded).
func (g *Gateway) Logout() {
	if !g.loggedIn {
		return
	}
	nonce, err := randomNonce7()
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, _, _ = g.doRequest(ctx, http.MethodGet, "/sslvpn/action/logout?arg="+nonce, "", nil)
	g.client.CloseIdleConnections()
}

func (g *Gateway) doRequest(ctx context.Context, method, path, contentType string, body []byte) ([]byte, *url.URL, error) {
	ref, err := url.Parse(path)
	if err != nil {
		return nil, nil, err
	}
	target := g.origin.ResolveReference(ref)
	var bodyReader io.Reader
	if body != nil {
		bodyReader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, target.String(), bodyReader)
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Accept", "*/*")
	req.Header.Set("User-Agent", clientUserAgent)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}

	resp, err := g.client.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()

	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return nil, nil, err
	}
	if len(data) > maxResponseBytes {
		return nil, nil, errors.New("gateway response exceeded 2 MiB")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, nil, fmt.Errorf("HTTP %d from %s", resp.StatusCode, path)
	}
	return data, resp.Request.URL, nil
}

func (g *Gateway) cookieValue(name string) string {
	u := *g.origin
	u.Path = "/sslvpn/action/loginv2"
	for _, c := range g.client.Jar.Cookies(&u) {
		if c.Name == name {
			return c.Value
		}
	}
	return ""
}

func (g *Gateway) parseFeatures() (uint64, error) {
	raw := g.cookieValue("s_funcset1")
	if raw == "" {
		return 0, nil
	}
	v, err := strconv.ParseUint(raw, 10, 32)
	if err != nil {
		return 0, fmt.Errorf("invalid s_funcset1 cookie %q", raw)
	}
	return v, nil
}

// encryptCredential applies RG-SSLVPN's AES-128-CBC credential encoding:
// random 16-byte key, fixed IV "sslvpnauthr5\x00\x00\x00\x00", PKCS#7 padding,
// returning Base64(key || ciphertext).
func encryptCredential(plain []byte) (string, error) {
	key := make([]byte, aes.BlockSize)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return "", err
	}
	return encryptCredentialWithKey(plain, key), nil
}

func encryptCredentialWithKey(plain, key []byte) string {
	pad := aes.BlockSize - (len(plain) % aes.BlockSize)
	buf := make([]byte, len(plain)+pad)
	copy(buf, plain)
	for i := len(plain); i < len(buf); i++ {
		buf[i] = byte(pad)
	}
	block, _ := aes.NewCipher(key)
	var iv [aes.BlockSize]byte
	copy(iv[:], "sslvpnauthr5")
	cipher.NewCBCEncrypter(block, iv[:]).CryptBlocks(buf, buf)

	combined := make([]byte, 0, len(key)+len(buf))
	combined = append(combined, key...)
	combined = append(combined, buf...)
	return base64.StdEncoding.EncodeToString(combined)
}

func parseLoginJSON(body []byte) (string, error) {
	var resp struct {
		Code json.RawMessage `json:"code"`
		Msg  string          `json:"msg"`
		Data struct {
			IPTunParam string `json:"iptunParam"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return "", errors.New("malformed JSON login response")
	}
	if len(resp.Code) == 0 {
		return "", errors.New("login JSON missing code")
	}
	codeStr := string(resp.Code)
	if resp.Code[0] == '"' {
		if err := json.Unmarshal(resp.Code, &codeStr); err != nil {
			return "", errors.New("invalid string code in login JSON")
		}
	}
	code, err := strconv.Atoi(codeStr)
	if err != nil {
		return "", fmt.Errorf("invalid login code %q", codeStr)
	}
	if code != 0 {
		if resp.Msg != "" {
			return "", authCodeErrorWithMsg(code, resp.Msg)
		}
		return "", authCodeError(code)
	}
	if resp.Data.IPTunParam == "" {
		return "", errors.New("login succeeded but iptunParam is empty")
	}
	return resp.Data.IPTunParam, nil
}

func authCodeError(code int) error {
	return authCodeErrorWithMsg(code, "")
}

func authCodeErrorWithMsg(code int, msg string) error {
	suffix := ""
	if msg != "" {
		suffix = " (" + msg + ")"
	}
	switch {
	case code == 7 || code == 27:
		return refused(fmt.Sprintf("authentication rejected (code %d): invalid username or password%s", code, suffix))
	case (code >= 96 && code <= 110) || (code >= 128 && code <= 143) || code >= 20000:
		return refused(fmt.Sprintf("gateway requires unsupported additional authentication (code %d)%s", code, suffix))
	default:
		return fmt.Errorf("gateway rejected login (code %d)%s", code, suffix)
	}
}

func isLegacyLoginOK(body []byte, finalURL *url.URL) bool {
	if bytes.Contains(body, []byte("login_ok.html")) || bytes.Contains(body, []byte("note.html")) {
		return true
	}
	if finalURL != nil {
		return strings.HasSuffix(finalURL.Path, "/login_ok.html") || strings.HasSuffix(finalURL.Path, "/note.html")
	}
	return false
}

var legacyCodePattern = regexp.MustCompile(`(?:[?&]|&amp;)code=([0-9]+)`)

func extractLegacyCode(body []byte, finalURL *url.URL) (int, bool) {
	if m := legacyCodePattern.FindSubmatch(body); m != nil {
		if c, err := strconv.Atoi(string(m[1])); err == nil {
			return c, true
		}
	}
	if finalURL != nil {
		if c, err := strconv.Atoi(finalURL.Query().Get("code")); err == nil {
			return c, true
		}
	}
	return 0, false
}

func randomNonce7() (string, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(9_000_000))
	if err != nil {
		return "", err
	}
	return strconv.FormatInt(n.Int64()+1_000_000, 10), nil
}
