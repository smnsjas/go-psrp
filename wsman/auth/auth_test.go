package auth

import (
	"encoding/base64"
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

// TestCredentials verifies Credentials struct.
func TestCredentials(t *testing.T) {
	const adminPassword = "secret"
	const adminDomain = "DOMAIN"
	creds := Credentials{
		Username: testAdminUsername,
		Password: adminPassword,
		Domain:   adminDomain,
	}

	if creds.Username != testAdminUsername {
		t.Errorf("Username = %q, want %q", creds.Username, testAdminUsername)
	}
	if creds.Password != adminPassword {
		t.Errorf("Password = %q, want %q", creds.Password, adminPassword)
	}
	if creds.Domain != adminDomain {
		t.Errorf("Domain = %q, want %q", creds.Domain, adminDomain)
	}
}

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

	// Create a test server that checks auth header
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authHeader := r.Header.Get(testAuthorizationHeader)
		if authHeader == "" {
			t.Error("missing Authorization header")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}

		if !strings.HasPrefix(authHeader, "Basic ") {
			t.Errorf("expected Basic auth, got: %s", authHeader)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}

		// Decode and verify credentials
		encoded := strings.TrimPrefix(authHeader, "Basic ")
		decoded, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			t.Errorf("failed to decode auth header: %v", err)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}

		expected := transportUsername + ":" + transportPassword
		if string(decoded) != expected {
			t.Errorf("decoded credentials = %q, want %q", string(decoded), expected)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}

		w.WriteHeader(http.StatusOK)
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

// TestNTLMAuth_Name verifies the auth scheme name.
func TestNTLMAuth_Name(t *testing.T) {
	auth := NewNTLMAuth(Credentials{})
	if auth.Name() != testNTLMScheme {
		t.Errorf("Name() = %q, want %q", auth.Name(), testNTLMScheme)
	}
}

// TestNTLMAuth_Transport verifies NTLM transport is created.
func TestNTLMAuth_Transport(t *testing.T) {
	creds := Credentials{
		Username: transportUsername,
		Password: transportPassword,
		Domain:   "TESTDOMAIN",
	}
	auth := NewNTLMAuth(creds)

	transport := auth.Transport(http.DefaultTransport)
	if transport == nil {
		t.Error("Transport returned nil")
	}

	// Verify it's not the same as the base transport (it should be wrapped)
	if transport == http.DefaultTransport {
		t.Error("Transport should wrap the base transport")
	}
}

// TestAuthenticator_Interface verifies both auth types implement Authenticator.
func TestAuthenticator_Interface(_ *testing.T) {
	var _ Authenticator = NewBasicAuth(Credentials{})
	var _ Authenticator = NewNTLMAuth(Credentials{})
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
