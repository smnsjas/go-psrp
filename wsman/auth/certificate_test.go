package auth

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"log"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

var _ Authenticator = (*CertificateAuth)(nil)

func clientIdentity(t *testing.T, name string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return clientIdentityWithKey(t, name, key)
}

func clientIdentityWithKey(t *testing.T, name string, key crypto.Signer) tls.Certificate {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

func certificateServer(t *testing.T, policy tls.ClientAuthType, trusted *x509.Certificate, handler http.HandlerFunc) *httptest.Server {
	t.Helper()
	roots := x509.NewCertPool()
	roots.AddCert(trusted)
	s := httptest.NewUnstartedServer(handler)
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	s.TLS = &tls.Config{MinVersion: tls.VersionTLS12, ClientAuth: policy, ClientCAs: roots}
	s.StartTLS()
	t.Cleanup(s.Close)
	return s
}

func TestCertificateAuth(t *testing.T) {
	id := clientIdentity(t, "client")
	a, err := NewCertificateAuth(id)
	if err != nil || a.Name() != "Certificate" {
		t.Fatalf("create certificate auth: %v", err)
	}
	s := certificateServer(t, tls.RequireAndVerifyClientCert, id.Leaf, func(w http.ResponseWriter, r *http.Request) {
		if len(r.TLS.VerifiedChains) == 0 || !id.Leaf.Equal(r.TLS.PeerCertificates[0]) {
			t.Error("wrong client identity")
		}
		const profile = "http://schemas.dmtf.org/wbem/wsman/1/wsman/secprofile/https/mutual"
		if r.Header.Get(testAuthorizationHeader) != profile || r.ProtoMajor != 1 {
			t.Error("expected the WinRM mutual profile on HTTP/1.1")
		}
		body, err := io.ReadAll(r.Body)
		if err != nil || string(body) != testSOAPRequest {
			t.Errorf("SOAP request changed: %v", err)
		}
		w.WriteHeader(http.StatusOK)
	})
	for _, version := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		base := s.Client().Transport.(*http.Transport).Clone()
		base.TLSClientConfig.MaxVersion = version
		base.TLSClientConfig.ClientSessionCache = tls.NewLRUClientSessionCache(1)
		base.TLSClientConfig.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			t.Error("inherited another client's identity")
			return nil, nil
		}
		client := &http.Client{Transport: a.Transport(base)}
		t.Cleanup(client.CloseIdleConnections)
		// Exercise both connection reuse and a fresh handshake.
		for i := range 3 {
			if i == 2 {
				client.CloseIdleConnections()
			}
			checkCertificateRequest(t, client, s.URL, version)
		}
		cfg := base.TLSClientConfig
		if len(cfg.Certificates) != 0 || cfg.GetClientCertificate == nil || cfg.ClientSessionCache == nil {
			t.Fatal("modified caller's TLS settings")
		}
	}
}

func checkCertificateRequest(t *testing.T, client *http.Client, target string, version uint16) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, target, strings.NewReader(testSOAPRequest))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.TLS.Version != version || req.Header.Get(testAuthorizationHeader) != "" {
		t.Fatal("unexpected response or mutated caller request")
	}
}

func TestCertificateAuthRejectsUnverifiedConnections(t *testing.T) {
	id := clientIdentity(t, "client")
	a, err := NewCertificateAuth(id)
	if err != nil {
		t.Fatal(err)
	}
	other := clientIdentity(t, "unrelated")
	unexpected := func(http.ResponseWriter, *http.Request) {
		t.Error("sent a request without mutual TLS")
	}
	noRequest := certificateServer(t, tls.NoClientCert, id.Leaf, unexpected)
	wrongCA := certificateServer(t, tls.RequestClientCert, other.Leaf, unexpected)
	valid := certificateServer(t, tls.RequireAndVerifyClientCert, id.Leaf, unexpected)
	plain := httptest.NewServer(http.HandlerFunc(unexpected))
	defer plain.Close()
	insecure := valid.Client().Transport.(*http.Transport).Clone()
	insecure.TLSClientConfig.InsecureSkipVerify = true // #nosec G402 -- must be rejected before dialing
	proxy := valid.Client().Transport.(*http.Transport).Clone()
	proxyURL, err := url.Parse(valid.URL)
	if err != nil {
		t.Fatal(err)
	}
	proxy.Proxy = http.ProxyURL(proxyURL)
	for _, tc := range []struct {
		name, target string
		base         http.RoundTripper
	}{
		{"plain HTTP", plain.URL, plain.Client().Transport},
		{"no certificate requested", noRequest.URL, noRequest.Client().Transport},
		{"no compatible certificate", wrongCA.URL, wrongCA.Client().Transport},
		{"unknown server", valid.URL, nil},
		{"unverified TLS", valid.URL, insecure},
		{"opaque transport", valid.URL, &MockRoundTripper{}},
		{"TLS proxy", valid.URL, proxy},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := &http.Client{Transport: a.Transport(tc.base)}
			defer client.CloseIdleConnections()
			resp, err := client.Post(tc.target, "application/soap+xml", strings.NewReader(testSOAPRequest))
			if err == nil {
				_ = resp.Body.Close()
				t.Fatal("accepted an unsafe connection")
			}
		})
	}
}

func TestCertificateAuthRefusesRedirect(t *testing.T) {
	id := clientIdentity(t, "client")
	a, err := NewCertificateAuth(id)
	if err != nil {
		t.Fatal(err)
	}
	s := certificateServer(t, tls.RequireAndVerifyClientCert, id.Leaf, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			t.Error("followed redirect")
		}
		http.Redirect(w, r, "/elsewhere", http.StatusTemporaryRedirect)
	})
	client := &http.Client{Transport: a.Transport(s.Client().Transport)}
	defer client.CloseIdleConnections()
	if resp, err := client.Post(s.URL, "application/soap+xml", strings.NewReader(testSOAPRequest)); err == nil {
		_ = resp.Body.Close()
		t.Error("accepted a redirect")
	}
}

func TestCertificateAuthRejectsInvalidIdentity(t *testing.T) {
	id := clientIdentity(t, "client")
	other := clientIdentity(t, "other")
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaID := clientIdentityWithKey(t, "rsa", rsaKey)
	if _, err := NewCertificateAuth(rsaID); err != nil {
		t.Fatal(err)
	}
	shortKey := ed25519.PrivateKey{1}
	for _, cert := range []tls.Certificate{
		{}, {Certificate: [][]byte{{1}}, PrivateKey: id.PrivateKey},
		{Certificate: id.Certificate}, {Certificate: id.Certificate, PrivateKey: (*ecdsa.PrivateKey)(nil)},
		{Certificate: id.Certificate, PrivateKey: &ecdsa.PrivateKey{}},
		{Certificate: rsaID.Certificate, PrivateKey: &rsa.PrivateKey{}},
		{Certificate: id.Certificate, PrivateKey: shortKey},
		{Certificate: id.Certificate, PrivateKey: &shortKey},
		{Certificate: id.Certificate, PrivateKey: other.PrivateKey, Leaf: other.Leaf},
	} {
		if _, err := NewCertificateAuth(cert); err == nil {
			t.Fatal("accepted an invalid identity")
		}
	}
}
