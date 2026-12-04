package ruijie

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha512"
	"errors"
	"fmt"
	"hash"
	"net"
	"net/netip"
	"sync/atomic"

	"github.com/pion/dtls/v3"
	"github.com/pion/dtls/v3/pkg/crypto/ciphersuite"
	"github.com/pion/dtls/v3/pkg/crypto/clientcertificate"
	"github.com/pion/dtls/v3/pkg/crypto/prf"
	"github.com/pion/dtls/v3/pkg/protocol/handshake"
	"github.com/pion/dtls/v3/pkg/protocol/recordlayer"
)

// Ruijie DTLS gateways frequently negotiate TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384 (0xc028),
// which is not in Pion DTLS's built-in cipher suite list.
const cipherSuiteECDHERSAAES256CBCSHA384 dtls.CipherSuiteID = 0xc028

var errCipherNotReady = errors.New("dtls: cipher suite not initialized")

type ecdheRSAAES256CBCSHA384 struct {
	cbc atomic.Pointer[ciphersuite.CBC]
}

var _ dtls.CipherSuite = (*ecdheRSAAES256CBCSHA384)(nil)

func (*ecdheRSAAES256CBCSHA384) ID() dtls.CipherSuiteID { return cipherSuiteECDHERSAAES256CBCSHA384 }
func (*ecdheRSAAES256CBCSHA384) String() string {
	return "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384"
}
func (*ecdheRSAAES256CBCSHA384) CertificateType() clientcertificate.Type {
	return clientcertificate.RSASign
}
func (*ecdheRSAAES256CBCSHA384) KeyExchangeAlgorithm() dtls.CipherSuiteKeyExchangeAlgorithm {
	return dtls.CipherSuiteKeyExchangeAlgorithmEcdhe
}
func (*ecdheRSAAES256CBCSHA384) AuthenticationType() dtls.CipherSuiteAuthenticationType {
	return dtls.CipherSuiteAuthenticationTypeCertificate
}
func (*ecdheRSAAES256CBCSHA384) ECC() bool                 { return true }
func (*ecdheRSAAES256CBCSHA384) HashFunc() func() hash.Hash { return sha512.New384 }
func (c *ecdheRSAAES256CBCSHA384) IsInitialized() bool      { return c.cbc.Load() != nil }

func (c *ecdheRSAAES256CBCSHA384) Init(masterSecret, clientRandom, serverRandom []byte, isClient bool) error {
	keys, err := prf.GenerateEncryptionKeys(masterSecret, clientRandom, serverRandom, 48, 32, 16, c.HashFunc())
	if err != nil {
		return err
	}
	var rc *ciphersuite.CBC
	if isClient {
		rc, err = ciphersuite.NewCBC(
			keys.ClientWriteKey, keys.ClientWriteIV, keys.ClientMACKey,
			keys.ServerWriteKey, keys.ServerWriteIV, keys.ServerMACKey,
			sha512.New384,
		)
	} else {
		rc, err = ciphersuite.NewCBC(
			keys.ServerWriteKey, keys.ServerWriteIV, keys.ServerMACKey,
			keys.ClientWriteKey, keys.ClientWriteIV, keys.ClientMACKey,
			sha512.New384,
		)
	}
	if err != nil {
		return err
	}
	c.cbc.Store(rc)
	return nil
}

func (c *ecdheRSAAES256CBCSHA384) Encrypt(pkt *recordlayer.RecordLayer, raw []byte) ([]byte, error) {
	rc := c.cbc.Load()
	if rc == nil {
		return nil, errCipherNotReady
	}
	return rc.Encrypt(pkt, raw)
}

func (c *ecdheRSAAES256CBCSHA384) Decrypt(header recordlayer.Header, raw []byte) ([]byte, error) {
	rc := c.cbc.Load()
	if rc == nil {
		return nil, errCipherNotReady
	}
	return rc.Decrypt(header, raw)
}

// ruijieCookieHook authenticates a 20-byte DTLS HelloVerifyRequest cookie using
// HMAC-SHA1(secret16, serverCookie). Initial empty cookies and cookies of any
// other length are left untouched.
func ruijieCookieHook(secret []byte) func(handshake.MessageClientHello) handshake.Message {
	key := bytes.Clone(secret)
	return func(hello handshake.MessageClientHello) handshake.Message {
		if len(hello.Cookie) == sha1.Size {
			mac := hmac.New(sha1.New, key)
			_, _ = mac.Write(hello.Cookie)
			hello.Cookie = mac.Sum(nil)
		}
		return &hello
	}
}

// dialDTLS establishes an authenticated DTLS 1.2 session to the gateway's UDP endpoint
// using the supplied UDPDialer (so packets bypass TUN and honor outbound dial options).
func dialDTLS(ctx context.Context, listenUDP UDPDialer, endpoint netip.AddrPort, serverName string, secret []byte, skipCertVerify bool) (net.Conn, error) {
	if !endpoint.IsValid() || endpoint.Port() == 0 {
		return nil, errors.New("dtls: invalid gateway endpoint")
	}
	if len(secret) != 16 {
		return nil, errors.New("dtls: secret must be 16 bytes")
	}
	if serverName == "" {
		serverName = endpoint.Addr().String()
	}

	pc, err := listenUDP(ctx, endpoint)
	if err != nil {
		return nil, fmt.Errorf("dtls listen udp: %w", err)
	}

	cfg := &dtls.Config{
		ServerName:             serverName,
		InsecureSkipVerify:     skipCertVerify,
		ClientHelloMessageHook: ruijieCookieHook(secret),
		CustomCipherSuites: func() []dtls.CipherSuite {
			return []dtls.CipherSuite{&ecdheRSAAES256CBCSHA384{}}
		},
		MTU: 1472,
	}

	conn, err := dtls.Client(pc, net.UDPAddrFromAddrPort(endpoint), cfg)
	if err != nil {
		_ = pc.Close()
		return nil, fmt.Errorf("dtls client: %w", err)
	}
	if err := conn.HandshakeContext(ctx); err != nil {
		_ = conn.Close()
		_ = pc.Close()
		return nil, fmt.Errorf("dtls handshake: %w", err)
	}
	return conn, nil
}
