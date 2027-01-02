package client

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/smnsjas/go-psrp/wsman"
	"github.com/smnsjas/go-psrp/wsman/auth"
)

func TestWSManClientPolicy(t *testing.T) {
	const target = "node"
	const explicit = "https://node:55/other"
	policy := wsman.DefaultClientConfig()
	policy.DefaultPorts = wsman.ClientDefaultPorts{HTTP: 8080, HTTPS: 8443}
	policy.URLPrefix = "management/winrm"
	policy.NetworkDelayMS = 750
	cfg := requestTestConfig()
	cfg.WSManConfig = &policy
	for _, tc := range []struct{ host, want string }{
		{target, "https://node:8443/management/winrm"},
		{explicit, explicit},
	} {
		u, err := endpointURL(tc.host, cfg)
		if err != nil || u.String() != tc.want {
			t.Fatalf("got %v (%v), want %s", u, err, tc.want)
		}
	}
	cfg.UseTLS = false
	cfg.AuthType = AuthDigest
	policy.AllowUnencrypted = true
	policy.TrustedHosts = target
	c, err := New(target, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close(t.Context()) }()
	policy.Auth.Digest = false
	policy.NetworkDelayMS = 1000
	worker, err := c.CreateWorker()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = worker.Close(t.Context()) }()
	for _, conn := range []*Client{c, worker} {
		if conn.endpoint != "http://node:8080/management/winrm" || conn.config.WSManOptions.NetworkDelay != 750*time.Millisecond || conn.config.ProxyURL != "direct" {
			t.Error("worker or client lost the original endpoint policy")
		}
	}
}

func TestDisabledWSManAuthentication(t *testing.T) {
	for _, kind := range []AuthType{AuthBasic, AuthNTLM, AuthDigest, AuthNegotiate, AuthKerberos, AuthCertificate} {
		cfg := requestTestConfig()
		cfg.AuthType = kind
		p := wsman.DefaultClientConfig()
		switch kind {
		case AuthBasic:
			p.Auth.Basic = false
		case AuthNTLM, AuthNegotiate:
			p.Auth.Negotiate = false
		case AuthDigest:
			p.Auth.Digest = false
		case AuthKerberos:
			p.Auth.Kerberos = false
		case AuthCertificate:
			p.Auth.Certificate = false
		}
		cfg.WSManConfig = &p
		if _, err := New("example.test", cfg); err == nil || !strings.Contains(err.Error(), "disabled") {
			t.Errorf("auth %d did not fail at the policy check: %v", kind, err)
		}
	}
}

func TestUnencryptedEndpointPolicy(t *testing.T) {
	for _, kind := range []AuthType{AuthBasic, AuthDigest} {
		cfg := requestTestConfig()
		cfg.UseTLS = false
		cfg.AuthType = kind
		cfg.TargetSPN = "WSMAN/trusted.test"
		policy := wsman.DefaultClientConfig()
		cfg.WSManConfig = &policy
		check := func(target string) {
			t.Helper()
			if c, err := New(target, cfg); err == nil {
				_ = c.Close(t.Context())
				t.Errorf("auth %d accepted unsafe destination %q", kind, target)
			}
		}
		policy.TrustedHosts = "trusted.test"
		check("trusted.test")
		policy.AllowUnencrypted = true
		check("http://trusted.test.other")
		check("http://trusted.test@other")
		check("other")
		cfg.ProxyURL = "http://example.test:8080"
		check("trusted.test")
		cfg.ProxyURL = ""
		policy.TrustedHosts = ""
		check("trusted.test")
		policy.TrustedHosts = "*"
		cfg.InsecureSkipVerify = true
		check("https://trusted.test")
		cfg.InsecureSkipVerify = false
		cfg.AuthType = AuthNTLM
		check("trusted.test")
	}
}

func TestWSManPasswordFallback(t *testing.T) {
	cfg := requestTestConfig()
	cfg.AuthType = AuthNegotiate
	if !canUsePasswordFallback(cfg, auth.ErrNoKerberosConfig) {
		t.Fatal("missing default configuration should allow password fallback")
	}
	for _, change := range []func(*Config){
		func(c *Config) { c.AuthType = AuthKerberos },
		func(c *Config) { c.Krb5ConfPath = "explicit.conf" },
		func(c *Config) { c.CCachePath = "cache" },
		func(c *Config) { c.KeytabPath = "keytab" },
		func(c *Config) { c.Password = "" },
		func(c *Config) { c.UseTLS = false },
		func(c *Config) { c.InsecureSkipVerify = true },
	} {
		other := cfg
		change(&other)
		if canUsePasswordFallback(other, auth.ErrNoKerberosConfig) {
			t.Error("unexpected fallback")
		}
	}
	if canUsePasswordFallback(cfg, errors.New("unrelated provider failure")) {
		t.Fatal("provider failure triggered fallback")
	}
}

// Exercise both connections, using only synthetic credentials on loopback.
func TestWSManSecurityProfiles(t *testing.T) {
	for _, tc := range []struct {
		name   string
		kind   AuthType
		secure bool
	}{
		{"basic-http", AuthBasic, false}, {"basic-https", AuthBasic, true},
		{"digest-http", AuthDigest, false}, {"digest-https", AuthDigest, true},
		{"mutual", AuthCertificate, true},
	} {
		t.Run(tc.name, func(t *testing.T) { checkSecurityProfile(t, tc.kind, tc.secure) })
	}
}

func checkSecurityProfile(t *testing.T, kind AuthType, secure bool) {
	t.Helper()
	cfg := requestTestConfig()
	cfg.UseTLS, cfg.AuthType = secure, kind
	settings := wsman.DefaultClientConfig()
	settings.AllowUnencrypted = !secure
	settings.TrustedHosts = "127.0.0.1"
	cfg.WSManConfig = &settings
	var requests atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/wsman" {
			t.Errorf("unexpected endpoint %s", r.URL.Path)
		}
		if !authenticatedReceive(t, cfg, w, r) {
			return
		}
		requests.Add(1)
		_, _ = io.WriteString(w, `<Envelope xmlns="http://www.w3.org/2003/05/soap-envelope">
			<Body><ReceiveResponse xmlns="`+wsman.NsShell+`"><Stream Name="stdout">YQ==</Stream></ReceiveResponse></Body></Envelope>`)
	}))
	defer srv.Close()
	if secure {
		if kind == AuthCertificate {
			srv.TLS = &tls.Config{MinVersion: tls.VersionTLS12, ClientAuth: tls.RequireAnyClientCert}
		}
		srv.StartTLS()
		cfg.TLSRootCAs = x509.NewCertPool()
		cfg.TLSRootCAs.AddCert(srv.Certificate())
		if kind == AuthCertificate {
			cfg.ClientCertificate = &srv.TLS.Certificates[0]
			cfg.Username, cfg.Password = "", ""
		}
	} else {
		srv.Start()
	}
	c, err := New(srv.URL, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close(t.Context()) }()
	for _, wc := range []*wsman.Client{c.wsman, c.poolReader} {
		_, err = wc.Receive(t.Context(), &wsman.EndpointReference{ResourceURI: wsman.ResourceURIPowerShell}, "")
		if err != nil {
			t.Fatal(err)
		}
	}
	if requests.Load() != 2 {
		t.Fatal("expected two authenticated requests")
	}
}

func authenticatedReceive(t *testing.T, cfg Config, w http.ResponseWriter, r *http.Request) bool {
	t.Helper()
	data, err := io.ReadAll(r.Body)
	if err != nil {
		t.Error(err)
	}
	header := r.Header.Get("Authorization")
	switch cfg.AuthType {
	case AuthBasic:
		if u, p, ok := r.BasicAuth(); !ok || u != cfg.Username || p != cfg.Password {
			t.Error("missing Basic credentials")
		}
	case AuthDigest:
		if header == "" && len(data) == 0 {
			w.Header().Set("WWW-Authenticate", `Digest realm="wsman", nonce="first", qop="auth", algorithm=SHA-256`)
			w.WriteHeader(http.StatusUnauthorized)
			return false
		}
		if !strings.HasPrefix(header, "Digest ") {
			t.Error("missing Digest authorization")
		}
	case AuthCertificate:
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 || !strings.HasSuffix(header, "/https/mutual") {
			t.Error("missing mutual authentication")
		}
	}
	if !strings.Contains(string(data), wsman.ActionReceive) {
		t.Error("missing WSMan Receive")
	}

	return true
}
