package ruijie

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// TunnelParams holds the parsed binary iptunParam TLV returned after login.
// Each TLV record uses type(u8), length(BE16), value.
type TunnelParams struct {
	Endpoint       netip.AddrPort   // chosen/primary endpoint
	Endpoints      []netip.AddrPort // all endpoints advertised by gateway (multi-homed gateways list multiple IPs)
	SessionID      []byte           // 32 bytes
	Secret         []byte           // 16 bytes for DTLS HMAC-SHA1 cookie
	Timeout        time.Duration
	Compression    bool
	DTLS12         bool
	RawDTLSVersion string
}

// String redacts session credentials in logs.
func (p TunnelParams) String() string {
	return fmt.Sprintf("endpoint=%s endpoints=%v dtls12=%t lzo=%t", p.Endpoint, p.Endpoints, p.DTLS12, p.Compression)
}

// OrderedEndpoints returns tunnel endpoints prioritized for dialing:
// 1) exact IP match with gatewayHost (critical for dual-homed gateways advertising LAN + WAN IPs),
// 2) non-private global IPv4 addresses,
// 3) remaining endpoints in gateway order.
func (p TunnelParams) OrderedEndpoints(gatewayHost string) []netip.AddrPort {
	if len(p.Endpoints) <= 1 {
		return append([]netip.AddrPort(nil), p.Endpoints...)
	}
	gwIP, gwErr := netip.ParseAddr(strings.TrimSpace(gatewayHost))

	var exact, public, other []netip.AddrPort
	for _, ep := range p.Endpoints {
		switch {
		case gwErr == nil && ep.Addr() == gwIP:
			exact = append(exact, ep)
		case !ep.Addr().IsPrivate() && !ep.Addr().IsLoopback() && !ep.Addr().IsLinkLocalUnicast():
			public = append(public, ep)
		default:
			other = append(other, ep)
		}
	}
	out := make([]netip.AddrPort, 0, len(p.Endpoints))
	out = append(out, exact...)
	out = append(out, public...)
	out = append(out, other...)
	return out
}

// ParseParams decodes a raw (already Base64-decoded) iptunParam TLV document.
func ParseParams(raw []byte) (TunnelParams, error) {
	var (
		p    TunnelParams
		host string
		port string
	)
	seen := make(map[byte]bool)
	for len(raw) > 0 {
		if len(raw) < 3 {
			return p, errors.New("truncated iptunParam TLV header")
		}
		typ := raw[0]
		n := int(binary.BigEndian.Uint16(raw[1:3]))
		raw = raw[3:]
		if n > len(raw) {
			return p, fmt.Errorf("truncated iptunParam TLV type %d", typ)
		}
		val := raw[:n]
		raw = raw[n:]
		if seen[typ] {
			return p, fmt.Errorf("duplicate iptunParam TLV type %d", typ)
		}
		seen[typ] = true

		switch typ {
		case 1:
			host = strings.TrimSpace(string(val))
		case 2:
			port = strings.TrimSpace(string(val))
		case 3:
			p.SessionID = append([]byte(nil), val...)
		case 4:
			secs, err := strconv.Atoi(strings.TrimSpace(string(val)))
			if err != nil || secs < 0 || secs > 86400 {
				return p, errors.New("invalid tunnel timeout in iptunParam")
			}
			p.Timeout = time.Duration(secs) * time.Second
		case 5:
			mode := strings.TrimSpace(string(val))
			switch mode {
			case "0":
				p.Compression = false
			case "1":
				p.Compression = true
			default:
				return p, fmt.Errorf("invalid LZO compression flag %q", mode)
			}
		case 6:
			p.Secret = append([]byte(nil), val...)
		case 7:
			p.RawDTLSVersion = strings.TrimSpace(string(val))
			p.DTLS12 = strings.Contains(strings.ToLower(p.RawDTLSVersion), "dtls1.2")
		default:
			// Ignore unknown optional TLV fields for forward compatibility.
		}
	}

	hostFields := strings.Fields(host)
	portFields := strings.Fields(port)
	if len(hostFields) == 0 {
		return p, errors.New("missing IPv4 tunnel endpoint host")
	}
	if len(portFields) == 0 {
		return p, errors.New("missing tunnel UDP port")
	}

	ports := make([]uint16, 0, len(portFields))
	for _, pf := range portFields {
		pn, err := strconv.ParseUint(pf, 10, 16)
		if err != nil || pn == 0 {
			return p, fmt.Errorf("invalid tunnel UDP port %q", pf)
		}
		ports = append(ports, uint16(pn))
	}

	for i, hf := range hostFields {
		ip, err := netip.ParseAddr(hf)
		if err != nil || !ip.Is4() {
			return p, fmt.Errorf("invalid IPv4 tunnel endpoint host %q", hf)
		}
		epPort := ports[0]
		if i < len(ports) {
			epPort = ports[i]
		}
		p.Endpoints = append(p.Endpoints, netip.AddrPortFrom(ip, epPort))
	}
	p.Endpoint = p.Endpoints[0]

	if len(p.SessionID) != 32 {
		return p, fmt.Errorf("unexpected tunnel session ID length %d (want 32)", len(p.SessionID))
	}
	if len(p.Secret) != 16 {
		return p, fmt.Errorf("unexpected DTLS secret length %d (want 16)", len(p.Secret))
	}
	return p, nil
}
