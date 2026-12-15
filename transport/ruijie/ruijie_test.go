package ruijie

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pion/dtls/v3"
	"github.com/pion/dtls/v3/pkg/protocol/handshake"
)

func decryptCredential(t *testing.T, encoded string) []byte {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatalf("base64 decode: %v", err)
	}
	if len(raw) < 32 || (len(raw)-16)%16 != 0 {
		t.Fatalf("unexpected encrypted length %d", len(raw))
	}
	key := raw[:16]
	ct := append([]byte(nil), raw[16:]...)
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatalf("aes: %v", err)
	}
	var iv [16]byte
	copy(iv[:], "sslvpnauthr5")
	cipher.NewCBCDecrypter(block, iv[:]).CryptBlocks(ct, ct)
	pad := int(ct[len(ct)-1])
	if pad == 0 || pad > 16 || pad > len(ct) {
		t.Fatalf("invalid pkcs7 pad %d", pad)
	}
	return ct[:len(ct)-pad]
}

func TestEncryptCredential(t *testing.T) {
	for _, sample := range []string{"a", "password123", "0123456789abcdef", `{"uname":"alice","passwd":"p@ss","sid":"1234"}`} {
		enc, err := encryptCredential([]byte(sample))
		if err != nil {
			t.Fatalf("encrypt %q: %v", sample, err)
		}
		got := string(decryptCredential(t, enc))
		if got != sample {
			t.Fatalf("roundtrip mismatch: got %q, want %q", got, sample)
		}
	}
}

func buildTLV(typ byte, val []byte) []byte {
	b := make([]byte, 3+len(val))
	b[0] = typ
	binary.BigEndian.PutUint16(b[1:3], uint16(len(val)))
	copy(b[3:], val)
	return b
}

func TestParseParams(t *testing.T) {
	sid := bytes.Repeat([]byte{0x20}, 32) // leading/trailing spaces must be preserved for binary fields
	sid[1] = 0xAA
	secret := bytes.Repeat([]byte{0x20}, 16)
	secret[0] = 0x20
	secret[15] = 0x20
	secret[5] = 0xBB

	var doc []byte
	doc = append(doc, buildTLV(1, []byte("10.205.216.230 117.187.188.78 "))...)
	doc = append(doc, buildTLV(2, []byte(" 8445"))...)
	doc = append(doc, buildTLV(3, sid)...)
	doc = append(doc, buildTLV(4, []byte("180"))...)
	doc = append(doc, buildTLV(5, []byte("1"))...)
	doc = append(doc, buildTLV(6, secret)...)
	doc = append(doc, buildTLV(7, []byte("dtls1.0;dtls1.2"))...)
	doc = append(doc, buildTLV(99, []byte("future-ext"))...) // unknown TLV ignored

	p, err := ParseParams(doc)
	if err != nil {
		t.Fatalf("ParseParams failed: %v", err)
	}
	if len(p.Endpoints) != 2 {
		t.Fatalf("endpoints = %v", p.Endpoints)
	}
	ordered := p.OrderedEndpoints("117.187.188.78")
	if ordered[0] != netip.MustParseAddrPort("117.187.188.78:8445") {
		t.Fatalf("ordered[0] = %v, want 117.187.188.78:8445", ordered[0])
	}
	if !bytes.Equal(p.SessionID, sid) {
		t.Fatalf("sessionID mismatch")
	}
	if !bytes.Equal(p.Secret, secret) {
		t.Fatalf("secret mismatch")
	}
	if !p.Compression || !p.DTLS12 || p.Timeout != 180*time.Second {
		t.Fatalf("unexpected params: %+v", p)
	}
}

func TestLZORoundTripAndBackRef(t *testing.T) {
	samples := [][]byte{
		[]byte("hello"),
		bytes.Repeat([]byte("ABCD"), 80),
		bytes.Repeat([]byte{0x45, 0x00, 0x00, 0x28}, 200),
	}
	for _, s := range samples {
		comp, err := lzoCompress(s)
		if err != nil {
			t.Fatalf("compress: %v", err)
		}
		got, err := lzoDecompress(comp, maxLZOSize)
		if err != nil {
			t.Fatalf("decompress: %v", err)
		}
		if !bytes.Equal(got, s) {
			t.Fatalf("lzo mismatch len %d vs %d", len(got), len(s))
		}
	}

	// Manually crafted LZO1X stream with overlapping match:
	// Literal 1 byte ('A') -> op=18 (18-17=1), 'A'; then M2 match len=5, dist=1, trailing=0:
	// code = ((5-1)<<5) | (0<<2) | 0 = 0x80 (len=(4)+1=5), next byte=0 -> dist=1; then EOF 17,0,0.
	stream := []byte{18, 'A', 0x80, 0x00, 17, 0, 0}
	out, err := lzoDecompress(stream, 64)
	if err != nil {
		t.Fatalf("decompress backref: %v", err)
	}
	if string(out) != "AAAAAA" {
		t.Fatalf("backref got %q, want %q", string(out), "AAAAAA")
	}

	if _, err := lzoDecompress(stream, 3); err == nil {
		t.Fatal("expected overflow error for small limit")
	}
}

func TestCookieHook(t *testing.T) {
	secret := []byte("0123456789abcdef")
	hook := ruijieCookieHook(secret)

	// Empty initial cookie must remain empty.
	empty := hook(handshake.MessageClientHello{}).(*handshake.MessageClientHello)
	if len(empty.Cookie) != 0 {
		t.Fatalf("expected empty cookie, got %x", empty.Cookie)
	}

	// 20-byte server HVR cookie must become HMAC-SHA1(secret, cookie).
	serverCookie := bytes.Repeat([]byte{0x42}, 20)
	h := hook(handshake.MessageClientHello{Cookie: serverCookie}).(*handshake.MessageClientHello)
	mac := hmac.New(sha1.New, secret)
	mac.Write(serverCookie)
	want := mac.Sum(nil)
	if !bytes.Equal(h.Cookie, want) {
		t.Fatalf("cookie mismatch: got %x, want %x", h.Cookie, want)
	}
}

func TestGatewayLoginV2AndLogout(t *testing.T) {
	b64Param := testPortalParams(0x11)

	var (
		mu        sync.Mutex
		loggedOut bool
		logoutArg string
	)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			http.SetCookie(w, &http.Cookie{Name: "rjsslvpnSID", Value: "abcdef1234567890", Path: "/"})
			http.SetCookie(w, &http.Cookie{Name: "s_funcset1", Value: "111", Path: "/"})
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"update":{"success":true}}`))
		case "/sslvpn/action/loginv2":
			var req map[string]any
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Errorf("decode loginv2: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			pwd := string(decryptCredential(t, req["pwd"].(string)))
			var cred2 map[string]string
			if err := json.Unmarshal(decryptCredential(t, req["passwd2"].(string)), &cred2); err != nil {
				t.Errorf("unmarshal passwd2: %v", err)
			}
			if pwd != "s3cr3t" || cred2["uname"] != "alice" || cred2["sid"] != "abcdef1234567890" {
				_, _ = w.Write([]byte(`{"code":7}`))
				return
			}
			_, _ = w.Write([]byte(`{"code":0,"data":{"iptunParam":"` + b64Param + `"}}`))
		case "/sslvpn/action/logout":
			mu.Lock()
			loggedOut = true
			logoutArg = r.URL.Query().Get("arg")
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	host, portStr, _ := net.SplitHostPort(srv.Listener.Addr().String())
	port, _ := strconv.Atoi(portStr)

	gw, err := NewGateway(GatewayOption{Host: host, Port: port, SkipCertVerify: true})
	if err != nil {
		t.Fatalf("NewGateway: %v", err)
	}
	res, err := gw.Login(context.Background(), "alice", "s3cr3t")
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	if !res.ExtendedHeartbeat || !res.Params.DTLS12 {
		t.Fatalf("unexpected auth result: %+v", res)
	}

	gw.Logout()
	mu.Lock()
	defer mu.Unlock()
	if !loggedOut || len(logoutArg) != 7 {
		t.Fatalf("expected 7-digit logout arg, loggedOut=%v arg=%q", loggedOut, logoutArg)
	}

	// Wrong password must return RefusedError.
	gw2, _ := NewGateway(GatewayOption{Host: host, Port: port, SkipCertVerify: true})
	_, err = gw2.Login(context.Background(), "alice", "wrong")
	var refusedErr *RefusedError
	if !errors.As(err, &refusedErr) {
		t.Fatalf("expected RefusedError, got %v", err)
	}
}

func makeSelfSignedRSA(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

type fakeLink struct {
	mu       sync.Mutex
	inCh     chan []byte
	outCh    chan []byte
	closedCh chan struct{}
}

func newFakeLink() *fakeLink {
	return &fakeLink{
		inCh:     make(chan []byte, 16),
		outCh:    make(chan []byte, 16),
		closedCh: make(chan struct{}),
	}
}

func (f *fakeLink) Read(buffers [][]byte, sizes []int, offset int) (int, error) {
	select {
	case pkt := <-f.outCh:
		n := copy(buffers[0][offset:], pkt)
		sizes[0] = n
		return 1, nil
	case <-f.closedCh:
		return 0, net.ErrClosed
	}
}

func (f *fakeLink) Write(buffers [][]byte, offset int) (int, error) {
	for _, b := range buffers {
		cp := append([]byte(nil), b[offset:]...)
		f.inCh <- cp
	}
	return len(buffers), nil
}

func makeDummyIPv4(payload byte) []byte {
	pkt := make([]byte, 20)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], 20)
	pkt[12], pkt[13], pkt[14], pkt[15] = 10, 8, 0, 2
	pkt[16], pkt[17], pkt[18], pkt[19] = 10, 8, 0, 1
	pkt[19] = payload
	return pkt
}

func TestDTLS0xC028AndSessionEndToEnd(t *testing.T) {
	cert := makeSelfSignedRSA(t)
	sid := bytes.Repeat([]byte{0xAB}, 32)
	secret := bytes.Repeat([]byte{0xCD}, 16)

	// Start a real DTLS 1.2 server restricted ONLY to 0xc028 (TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384).
	udpAddr := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0}
	ln, err := dtls.Listen("udp4", udpAddr, &dtls.Config{
		Certificates:            []tls.Certificate{cert},
		InsecureSkipVerifyHello: true,                   // standard Pion server checks raw cookie echo, not Ruijie's HMAC-SHA1 cookie
		CipherSuites:            []dtls.CipherSuiteID{}, // empty built-ins -> force our custom 0xc028 suite
		CustomCipherSuites: func() []dtls.CipherSuite {
			return []dtls.CipherSuite{&ecdheRSAAES256CBCSHA384{}}
		},
		MTU: 1472,
	})
	if err != nil {
		t.Fatalf("dtls.Listen: %v", err)
	}
	defer ln.Close()

	dtlsEndpoint := ln.Addr().(*net.UDPAddr).AddrPort()
	var rawParam []byte
	rawParam = append(rawParam, buildTLV(1, []byte(dtlsEndpoint.Addr().String()))...)
	rawParam = append(rawParam, buildTLV(2, []byte(strconv.Itoa(int(dtlsEndpoint.Port()))))...)
	rawParam = append(rawParam, buildTLV(3, sid)...)
	rawParam = append(rawParam, buildTLV(4, []byte("180"))...)
	rawParam = append(rawParam, buildTLV(5, []byte("1"))...) // enable LZO
	rawParam = append(rawParam, buildTLV(6, secret)...)
	rawParam = append(rawParam, buildTLV(7, []byte("dtls1.2"))...)
	b64Param := base64.StdEncoding.EncodeToString(rawParam)

	httpSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			http.SetCookie(w, &http.Cookie{Name: "rjsslvpnSID", Value: "sid123", Path: "/"})
			http.SetCookie(w, &http.Cookie{Name: "s_funcset1", Value: "111", Path: "/"})
			w.WriteHeader(http.StatusOK)
		case "/sslvpn/action/loginv2":
			_, _ = w.Write([]byte(`{"code":0,"data":{"iptunParam":"` + b64Param + `"}}`))
		case "/sslvpn/action/logout":
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer httpSrv.Close()

	// Mock Ruijie DTLS server goroutine.
	clientDone := make(chan struct{})
	defer close(clientDone)
	srvErr := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			srvErr <- err
			return
		}
		defer conn.Close()
		if err := conn.(*dtls.Conn).HandshakeContext(context.Background()); err != nil {
			srvErr <- err
			return
		}

		writeLZO := func(frame []byte) error {
			c, err := lzoCompress(frame)
			if err != nil {
				return err
			}
			_, err = conn.Write(c)
			return err
		}

		buf := make([]byte, 4096)
		gotPing := false
		for {
			_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
			n, err := conn.Read(buf)
			if err != nil {
				srvErr <- err
				return
			}
			frame, err := lzoDecompress(buf[:n], maxLZOSize)
			if err != nil {
				srvErr <- err
				return
			}
			switch frame[0] {
			case frameControl:
				flags := frame[2]
				if flags == ctrlACK {
					continue
				}
				seq := binary.BigEndian.Uint16(frame[5:7])
				tlv := frame[9:]
				// ACK the client's control message.
				ack := []byte{frameControl, ctrlVersion, ctrlACK, 0, 0, 0, 0, 0, 0}
				binary.BigEndian.PutUint16(ack[7:9], seq)
				if err := writeLZO(ack); err != nil {
					srvErr <- err
					return
				}
				if len(tlv) >= 2 && tlv[0] == 2 {
					// Send config: 0x81 IP+mask, 0x82 DNS, 0x89 route (10.1.2.94/32:22, 10.2.0.0/24:1-65535), 0x8d over
					var payload []byte
					payload = append(payload, cfgTLVAddress, 8, 10, 99, 0, 5, 255, 255, 255, 0)
					payload = append(payload, cfgTLVDNS, 4, 10, 99, 0, 1)
					payload = append(payload, cfgTLVRoute, 13, 10, 1, 2, 94, 255, 255, 255, 255, 0, 22, 0, 22, 0x01)
					payload = append(payload, cfgTLVRoute, 13, 10, 2, 0, 0, 255, 255, 255, 0, 0, 1, 255, 255, 0x04)
					payload = append(payload, cfgTLVOver, 0)
					cfgFrame := make([]byte, 9+len(payload))
					cfgFrame[0] = frameControl
					cfgFrame[1] = ctrlVersion
					cfgFrame[2] = ctrlData
					binary.BigEndian.PutUint16(cfgFrame[3:5], uint16(len(payload)))
					binary.BigEndian.PutUint16(cfgFrame[5:7], 1)
					copy(cfgFrame[9:], payload)
					if err := writeLZO(cfgFrame); err != nil {
						srvErr <- err
						return
					}
				}
			case frameExtPing:
				gotPing = true
				// Echo back a valid 39-byte heartbeat.
				reply := append([]byte(nil), frame...)
				_ = writeLZO(reply)
			case frameIPv4:
				// Echo back IPv4 packet with last byte flipped.
				reply := append([]byte(nil), frame...)
				reply[len(reply)-1] ^= 0xFF
				if err := writeLZO(reply); err != nil {
					srvErr <- err
					return
				}
				// Then send frameClose to verify ErrSessionEnded propagation.
				_ = gotPing
				srvErr <- writeLZO([]byte{frameClose, 3})
				// Keep DTLS open until the client has read the application close
				// frame. Otherwise a transport close alert can win the race.
				<-clientDone
				return
			}
		}
	}()

	host, portStr, _ := net.SplitHostPort(httpSrv.Listener.Addr().String())
	port, _ := strconv.Atoi(portStr)
	gw, err := NewGateway(GatewayOption{Host: host, Port: port, SkipCertVerify: true})
	if err != nil {
		t.Fatalf("NewGateway: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	sess, err := Open(ctx, gw, "alice", "pass")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer sess.Close()

	if sess.Address != netip.MustParseAddr("10.99.0.5") {
		t.Fatalf("address = %v", sess.Address)
	}
	if len(sess.Routing.DNS) != 1 || sess.Routing.DNS[0] != "10.99.0.1" {
		t.Fatalf("dns = %v", sess.Routing.DNS)
	}
	if len(sess.Routing.IP) != 2 {
		t.Fatalf("routes = %+v", sess.Routing.IP)
	}
	if !sess.Routing.MatchIP(netip.MustParseAddr("10.1.2.94"), 22, "tcp") {
		t.Fatal("expected 10.1.2.94:22/tcp to match")
	}
	if sess.Routing.MatchIP(netip.MustParseAddr("10.1.2.94"), 22, "udp") {
		t.Fatal("expected 10.1.2.94:22/udp not to match tcp-only route")
	}
	if !sess.Routing.MatchIP(netip.MustParseAddr("10.2.0.42"), 443, "udp") {
		t.Fatal("expected 10.2.0.42:443/udp to match /24 all-proto route")
	}

	link := newFakeLink()
	defer close(link.closedCh)
	sess.Start(link)

	// Send an IPv4 packet through link -> DTLS -> server -> echo back -> link.
	link.outCh <- makeDummyIPv4(0x55)

	select {
	case got := <-link.inCh:
		if got[len(got)-1] != (0x55 ^ 0xFF) {
			t.Fatalf("unexpected echoed packet tail %x", got[len(got)-1])
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for echoed IPv4 packet")
	}

	// Wait for frameClose -> ErrSessionEnded.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if err := sess.Failed(); err != nil {
			if !errors.Is(err, ErrSessionEnded) || !strings.Contains(err.Error(), "reason 3") {
				t.Fatalf("unexpected failure: %v", err)
			}
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if sess.Failed() == nil {
		t.Fatal("expected session failure after frameClose")
	}
	if err := <-srvErr; err != nil {
		t.Fatalf("mock DTLS server error: %v", err)
	}
}

func testPortalParams(id byte) string {
	sid := bytes.Repeat([]byte{id}, 32)
	secret := bytes.Repeat([]byte{0x22}, 16)
	var rawParam []byte
	rawParam = append(rawParam, buildTLV(1, []byte("10.0.0.1"))...)
	rawParam = append(rawParam, buildTLV(2, []byte("8445"))...)
	rawParam = append(rawParam, buildTLV(3, sid)...)
	rawParam = append(rawParam, buildTLV(4, []byte("180"))...)
	rawParam = append(rawParam, buildTLV(5, []byte("0"))...)
	rawParam = append(rawParam, buildTLV(6, secret)...)
	rawParam = append(rawParam, buildTLV(7, []byte("dtls1.0;dtls1.2"))...)
	return base64.StdEncoding.EncodeToString(rawParam)

}

func TestGatewayAccountIsolation(t *testing.T) {
	// Both clients use the same loopback IP, gateway and default empty hardware ID.
	// Keep both signed in, then close just the first session and verify the second.
	var mu sync.Mutex
	active := map[string]string{}
	issued := 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.URL.Path == "/" {
			issued++
			http.SetCookie(w, &http.Cookie{Name: "rjsslvpnSID", Value: strconv.Itoa(issued), Path: "/"})
			http.SetCookie(w, &http.Cookie{Name: "s_funcset1", Value: "111", Path: "/"})
			w.Write([]byte(`{"update":{"success":true}}`))
			return
		}
		cookie, err := r.Cookie("rjsslvpnSID")
		if err != nil {
			t.Error(err)
			w.WriteHeader(400)
			return
		}
		switch r.URL.Path {
		case "/sslvpn/action/loginv2":
			var req struct {
				Uname string
				Hid   string
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Hid != "" || active[cookie.Value] != "" {
				t.Error("unexpected shared session")
				w.WriteHeader(400)
				return
			}
			active[cookie.Value] = req.Uname
			w.Write([]byte(`{"code":0,"data":{"iptunParam":"` + testPortalParams(byte(issued)) + `"}}`))
		case "/sslvpn/action/logout":
			delete(active, cookie.Value)
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	host, p, _ := net.SplitHostPort(srv.Listener.Addr().String())
	port, _ := strconv.Atoi(p)
	login := func(name string) *Gateway {
		gw, err := NewGateway(GatewayOption{Host: host, Port: port, SkipCertVerify: true})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := gw.Login(t.Context(), name, "test-only"); err != nil {
			t.Fatal(err)
		}
		return gw
	}
	check := func(want int) {
		t.Helper()
		mu.Lock()
		defer mu.Unlock()
		if len(active) != want || (want == 2 && active["1"] != "alice") || (want > 0 && active["2"] != "bob") {
			t.Fatalf("unexpected mock sessions: %v", active)
		}
	}
	a, b := login("alice"), login("bob")
	check(2)
	a.Logout()
	check(1)
	b.Logout()
	check(0)
}

func TestSessionEndReason(t *testing.T) {
	if sessionEndError(nil) != ErrSessionEnded {
		t.Fatal("missing reason must not become zero")
	}
	for _, code := range []byte{0, 3, 137} {
		err := sessionEndError([]byte{code})
		var end *SessionEndError
		if !errors.Is(err, ErrSessionEnded) || !errors.As(err, &end) || end.Reason != code {
			t.Fatalf("lost reason %d: %v", code, err)
		}
	}
}
