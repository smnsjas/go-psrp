package auth

import (
	"encoding/base64"
	"encoding/binary"
	"math"
	"net/http"
	"strings"
	"testing"
)

func TestNTLMAuth_Name_WithCBT(t *testing.T) {
	creds := Credentials{
		Username: testUsername,
		Password: testPassword,
		Domain:   testDomain,
	}

	// Test without CBT
	auth := NewNTLMAuth(creds)
	if auth.Name() != testNTLMScheme {
		t.Errorf("Name() = %s; want NTLM", auth.Name())
	}

	// Test with CBT enabled
	authCBT := NewNTLMAuth(creds, WithCBT(true))
	if authCBT.Name() != testNTLMScheme {
		t.Errorf("Name() with CBT = %s; want NTLM", authCBT.Name())
	}
}

func TestNTLMAuth_Transport_ReturnsRoundTripper(t *testing.T) {
	creds := Credentials{
		Username: testUsername,
		Password: testPassword,
	}

	auth := NewNTLMAuth(creds)
	base := &MockRoundTripper{
		RoundTripFunc: func(req *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200}, nil
		},
	}

	rt := auth.Transport(base)
	if rt == nil {
		t.Error("Transport() returned nil")
	}
}

func TestNTLMAuth_WithCBT_Option(t *testing.T) {
	creds := Credentials{}

	// Default should have CBT disabled
	auth := NewNTLMAuth(creds)
	if auth.enableCBT {
		t.Error("CBT should be disabled by default")
	}

	// With CBT enabled
	authCBT := NewNTLMAuth(creds, WithCBT(true))
	if !authCBT.enableCBT {
		t.Error("CBT should be enabled when WithCBT(true) is passed")
	}

	// With CBT explicitly disabled
	authNoCBT := NewNTLMAuth(creds, WithCBT(false))
	if authNoCBT.enableCBT {
		t.Error("CBT should be disabled when WithCBT(false) is passed")
	}
}

func TestNTLMRequiresVerifiedHTTPS(t *testing.T) {
	called := false
	base := &MockRoundTripper{
		RoundTripFunc: func(req *http.Request) (*http.Response, error) {
			called = true
			return &http.Response{StatusCode: http.StatusOK}, nil
		},
	}
	rt := NewNTLMAuth(Credentials{Username: testUsername, Password: testPassword}).Transport(base)
	req, _ := http.NewRequest("POST", "http://example.com", strings.NewReader(testSOAPRequest))
	if _, err := rt.RoundTrip(req); err == nil || called {
		t.Fatalf("plaintext NTLM was not rejected before sending: called=%t, err=%v", called, err)
	}
}

func TestNTLMChallengeValidation(t *testing.T) {
	challenge := make([]byte, 52)
	copy(challenge, "NTLMSSP\x00")
	binary.LittleEndian.PutUint32(challenge[8:], 2)
	binary.LittleEndian.PutUint16(challenge[40:], 4)
	binary.LittleEndian.PutUint32(challenge[44:], 48)
	for _, raw := range [][]byte{nil, challenge[:8], challenge[:47], make([]byte, 48)} {
		if _, err := parseNTLMChallenge(base64.StdEncoding.EncodeToString(raw)); err == nil {
			t.Fatalf("accepted invalid header with %d bytes", len(raw))
		}
	}
	parsed, err := parseNTLMChallenge(base64.StdEncoding.EncodeToString(challenge))
	if err != nil {
		t.Fatal(err)
	}
	if err := validateNTLMTargetInfo(parsed, true); err != nil {
		t.Fatal(err)
	}
	rt := &ntlmRoundTripper{enableCBT: true}
	if _, err := rt.authenticateMessage(parsed, &http.Response{}, "fixture"); err == nil {
		t.Fatal("channel binding without verified TLS")
	}
	if err := validateNTLMTargetInfo(parsed[:48], true); err == nil {
		t.Fatal("accepted missing target fields")
	}
	parsed[48] = 7
	if err := validateNTLMTargetInfo(parsed, false); err == nil {
		t.Fatal("accepted invalid timestamp")
	}
}

func TestNTLMResponseSizeIncludesBinding(t *testing.T) {
	const length = math.MaxUint16 - 48
	challenge := make([]byte, 48+length)
	binary.LittleEndian.PutUint16(challenge[40:], length)
	binary.LittleEndian.PutUint32(challenge[44:], 48)
	// One opaque AV pair and a four-byte terminator.
	binary.LittleEndian.PutUint16(challenge[48:], 1)
	binary.LittleEndian.PutUint16(challenge[50:], length-8)
	if err := validateNTLMTargetInfo(challenge, false); err != nil {
		t.Fatal(err)
	}
	if err := validateNTLMTargetInfo(challenge, true); err == nil {
		t.Fatal("accepted a response with no space for channel binding")
	}
}
