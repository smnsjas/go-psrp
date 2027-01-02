package auth

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"reflect"
	"strings"
)

// DSP0226 C.3.5 defines the Authorization value for mutual HTTPS.
const mutualProfile = "http://schemas.dmtf.org/wbem/wsman/1/wsman/secprofile/https/mutual"

// CertificateAuth authenticates WinRM requests with a TLS client certificate.
type CertificateAuth struct {
	cert *tls.Certificate
}

// NewCertificateAuth checks the leaf certificate and its signing key.
// The caller must not modify the certificate or key while it is in use.
func NewCertificateAuth(cert tls.Certificate) (*CertificateAuth, error) {
	if len(cert.Certificate) == 0 {
		return nil, errors.New("missing TLS client certificate")
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return nil, errors.New("invalid TLS client certificate")
	}
	key, ok := cert.PrivateKey.(crypto.Signer)
	if !ok || (reflect.ValueOf(key).Kind() == reflect.Pointer && reflect.ValueOf(key).IsNil()) {
		return nil, errors.New("missing TLS client signing key")
	}
	if !hasSigningKeyMaterial(key) {
		return nil, errors.New("invalid TLS client signing key")
	}
	pub, ok := leaf.PublicKey.(interface{ Equal(crypto.PublicKey) bool })
	if !ok || !pub.Equal(key.Public()) {
		return nil, errors.New("TLS client certificate and signing key do not match")
	}
	cert.Leaf = leaf
	return &CertificateAuth{cert: &cert}, nil
}

// Public and Equal assume the standard library's key fields are populated.
// Other signers, such as hardware-backed keys, manage their own key material.
func hasSigningKeyMaterial(key crypto.Signer) bool {
	switch k := key.(type) {
	case *rsa.PrivateKey:
		return k.N != nil && k.D != nil
	case *ecdsa.PrivateKey:
		return k.X != nil && k.Y != nil && k.D != nil //nolint:staticcheck // SA1019: check for missing fields before calling Equal.
	case ed25519.PrivateKey:
		return len(k) == ed25519.PrivateKeySize
	case *ed25519.PrivateKey:
		return len(*k) == ed25519.PrivateKeySize
	default:
		return true
	}
}

// Name returns the WinRM authentication scheme.
func (*CertificateAuth) Name() string { return "Certificate" }

// Transport isolates the certificate and connections from other clients.
// The base must use the standard HTTPS transport and verify its server.
func (a *CertificateAuth) Transport(base http.RoundTripper) http.RoundTripper {
	if base == nil {
		base = http.DefaultTransport
	}
	tr, ok := base.(*http.Transport)
	if !ok || tr == nil || a.cert == nil {
		return &certificateTransport{}
	}
	tr = tr.Clone()
	if tr.TLSClientConfig == nil {
		tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	cfg := tr.TLSClientConfig
	cfg.MinVersion = max(cfg.MinVersion, tls.VersionTLS12)
	cfg.Certificates = []tls.Certificate{*a.cert}
	cfg.GetClientCertificate = nil
	// A resumed session does not report which certificate was presented.
	cfg.ClientSessionCache = nil
	tr.Protocols = new(http.Protocols)
	tr.Protocols.SetHTTP1(true)
	cfg.NextProtos = []string{"http/1.1"}

	// net/http uses TLSClientConfig for both the proxy and the target.
	// Reject TLS proxies before either handshake, including environment proxies.
	if proxy := tr.Proxy; proxy != nil {
		tr.Proxy = func(req *http.Request) (*url.URL, error) {
			u, err := proxy(req)
			if u != nil && strings.EqualFold(u.Scheme, schemeHTTPS) {
				return nil, errors.New("TLS client certificate authentication does not support HTTPS proxies")
			}
			return u, err
		}
	}
	return &certificateTransport{base: tr, leaf: a.cert.Certificate[0]}
}

type certificateTransport struct {
	base *http.Transport
	leaf []byte
}

func (t *certificateTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if err := requireVerifiedTLS(req, t.base); err != nil {
		return nil, err
	}
	if req.Response != nil {
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, errors.New("refusing redirect with TLS client certificate")
	}
	// HTTP/1 calls GotConn before writing headers or SOAP data. A TLS
	// handshake can succeed even when the server never asked for our cert.
	var refused bool
	trace := &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
		conn, ok := info.Conn.(*tls.Conn)
		if ok && !refused {
			state := conn.ConnectionState()
			if len(state.VerifiedChains) > 0 && len(state.LocalCertificate) > 0 && bytes.Equal(state.LocalCertificate[0], t.leaf) {
				return
			}
		}
		refused = true
		_ = info.Conn.Close()
	}}
	r := req.Clone(httptrace.WithClientTrace(req.Context(), trace))
	r.Header.Set(headerAuthorization, mutualProfile)
	resp, err := t.base.RoundTrip(r)
	if refused {
		if resp != nil {
			_ = resp.Body.Close()
		}
		return nil, errors.New("WinRM connection did not present the TLS client certificate")
	}
	return resp, err
}

func (t *certificateTransport) CloseIdleConnections() {
	if t.base != nil {
		t.base.CloseIdleConnections()
	}
}
