package auth

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const (
	testAdminUsername   = "admin"
	testUsername        = "user"
	testPassword        = "pass"
	testDomain          = "domain"
	testNTLMScheme      = "NTLM"
	transportUsername   = "testuser"
	transportPassword   = "testpass"
	missingUsernameCase = "missing_username"
)

var (
	_ Authenticator = (*BasicAuth)(nil)
	_ Authenticator = (*NTLMAuth)(nil)
	_ Authenticator = (*NegotiateAuth)(nil)
)

// TestBasicAuth_Name verifies the auth scheme name.
func TestBasicAuth_Name(t *testing.T) {
	auth := NewBasicAuth(Credentials{})
	if auth.Name() != "Basic" {
		t.Errorf("Name() = %q, want %q", auth.Name(), "Basic")
	}
}

// TestBasicAuth_Transport verifies the transport wrapper.
func TestBasicAuth_Transport(t *testing.T) {
	creds := Credentials{
		Username: transportUsername,
		Password: transportPassword,
	}
	auth := NewBasicAuth(creds)

	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		username, password, ok := r.BasicAuth()
		if !ok || username != creds.Username || password != creds.Password {
			t.Error("missing or incorrect Basic credentials")
			w.WriteHeader(http.StatusUnauthorized)
		}
	}))
	defer server.Close()

	// Create client with auth transport
	client := &http.Client{
		Transport: auth.Transport(server.Client().Transport),
	}

	resp, err := client.Get(server.URL)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusOK)
	}
}

// NTLM must not retry a request when the server offers only Basic.
func TestNTLMAuth_Transport(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil || string(body) != testSOAPRequest || r.ProtoMajor != 1 {
			t.Error("expected an HTTP/1.1 request with the original SOAP body")
		}
		if r.Header.Get(testAuthorizationHeader) != "" {
			t.Error("sent credentials without an NTLM challenge")
		}
		w.Header().Set(testChallengeHeader, "Basic")
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer server.Close()

	auth := NewNTLMAuth(Credentials{Username: transportUsername, Password: transportPassword})
	client := &http.Client{Transport: auth.Transport(server.Client().Transport)}
	defer client.CloseIdleConnections()
	resp, err := client.Post(server.URL, "application/soap+xml", strings.NewReader(testSOAPRequest))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", resp.StatusCode)
	}
}

func TestCredentials_Validate(t *testing.T) {
	tests := []struct {
		name    string
		creds   Credentials
		wantErr bool
	}{
		{
			name: "valid_user_pass",
			creds: Credentials{
				Username: testUsername,
				Password: testPassword,
			},
			wantErr: false,
		},
		{
			name: "valid_domain_user_pass",
			creds: Credentials{
				Username: testUsername,
				Password: testPassword,
				Domain:   testDomain,
			},
			wantErr: false,
		},
		{
			name: missingUsernameCase,
			creds: Credentials{
				Username: "",
				Password: testPassword,
			},
			wantErr: true,
		},
		{
			name: "missing_password_basic",
			creds: Credentials{
				Username: testUsername,
				Password: "",
			},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := tt.creds.Validate(); (err != nil) != tt.wantErr {
				t.Errorf("Validate() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestCredentials_ValidateForKerberos(t *testing.T) {
	tests := []struct {
		name    string
		creds   Credentials
		wantErr bool
	}{
		{
			name: "valid_kerb",
			creds: Credentials{
				Username: testUsername,
			},
			wantErr: false,
		},
		{
			name: "valid_kerb_with_pass",
			creds: Credentials{
				Username: testUsername,
				Password: testPassword,
			},
			wantErr: false,
		},
		{
			name: missingUsernameCase,
			creds: Credentials{
				Username: "",
			},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := tt.creds.ValidateForKerberos(); (err != nil) != tt.wantErr {
				t.Errorf("ValidateForKerberos() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestCredentialTransportsRejectOpaqueTLSPolicy(t *testing.T) {
	base := &MockRoundTripper{RoundTripFunc: func(*http.Request) (*http.Response, error) {
		t.Fatal("sent a request through an unverified transport")
		return nil, nil
	}}
	for _, a := range []Authenticator{NewBasicAuth(Credentials{}), NewNTLMAuth(Credentials{})} {
		req := httptest.NewRequest(http.MethodPost, "https://example.test", strings.NewReader("body"))
		if _, err := a.Transport(base).RoundTrip(req); err == nil {
			t.Errorf("%s accepted an opaque transport", a.Name())
		}
	}
}
