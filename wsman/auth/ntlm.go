package auth

import (
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net/http"

	"github.com/Azure/go-ntlmssp"
	"github.com/go-krb5/krb5/gssapi"
	ntlmcbt "github.com/smnsjas/go-ntlm-cbt"
)

// NTLMAuth implements NTLM authentication with optional Channel Binding Token (CBT) support.
type NTLMAuth struct {
	creds     Credentials
	enableCBT bool
}

// NTLMAuthOption configures NTLM authentication.
type NTLMAuthOption func(*NTLMAuth)

// WithCBT enables Channel Binding Tokens for Extended Protection.
// When enabled, the NTLM authentication will include a CBT derived from
// the TLS server certificate, protecting against NTLM relay attacks.
func WithCBT(enable bool) NTLMAuthOption {
	return func(a *NTLMAuth) {
		a.enableCBT = enable
	}
}

// NewNTLMAuth creates a new NTLM authentication handler.
// By default, CBT is disabled for backwards compatibility.
// Use WithCBT(true) to enable Extended Protection.
func NewNTLMAuth(creds Credentials, opts ...NTLMAuthOption) *NTLMAuth {
	a := &NTLMAuth{creds: creds}
	for _, opt := range opts {
		opt(a)
	}
	return a
}

// Name returns the authentication scheme name.
func (a *NTLMAuth) Name() string {
	return schemeNTLM
}

// Transport requires a standard *http.Transport with verified HTTPS.
// It clones the base to isolate connection-oriented NTLM authentication.
func (a *NTLMAuth) Transport(base http.RoundTripper) http.RoundTripper {
	return &ntlmRoundTripper{
		base:      connectionAuthTransport(base),
		creds:     a.creds,
		enableCBT: a.enableCBT,
		gate:      make(chan struct{}, 1),
	}
}

type ntlmRoundTripper struct {
	base      http.RoundTripper
	creds     Credentials
	enableCBT bool
	gate      chan struct{}
}

func (rt *ntlmRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if err := requireVerifiedTLS(req, rt.base); err != nil {
		return nil, err
	}
	body, err := requestBody(req)
	if err != nil {
		return nil, err
	}
	select {
	case rt.gate <- struct{}{}:
		defer func() { <-rt.gate }()
	case <-req.Context().Done():
		return nil, req.Context().Err()
	}

	// Reusing a connection already authenticated with NTLM needs no token.
	resp, _, err := authRoundTrip(rt.base, requestWithBody(req, body), nil)
	if err != nil || resp.StatusCode != http.StatusUnauthorized {
		return resp, err
	}
	scheme, _ := authChallenge(resp.Header, schemeNTLM, schemeNegotiate)
	if scheme == "" {
		return resp, nil
	}

	// A server may already have sent a challenge. A new exchange always
	// starts by sending its own Type 1 so Type 2 belongs to this context.
	drainAuthResponse(resp)
	return rt.authenticate(req, body, scheme)
}

func (rt *ntlmRoundTripper) authenticate(req *http.Request, body []byte, scheme string) (*http.Response, error) {
	initial, err := ntlmssp.NewNegotiateMessage("", "")
	if err != nil {
		return nil, fmt.Errorf("create NTLM negotiate message: %w", err)
	}
	probe := requestWithBody(req, nil)
	setAuthToken(probe, scheme, initial)
	challengeResp, conn, err := authRoundTrip(rt.base, probe, nil)
	if err != nil {
		return nil, err
	}
	if challengeResp.StatusCode != http.StatusUnauthorized {
		if challengeResp.StatusCode >= http.StatusMultipleChoices {
			return challengeResp, nil
		}
		drainAuthResponse(challengeResp)
		return nil, errors.New("NTLM authentication did not return a challenge")
	}

	if conn == nil || challengeResp.TLS == nil || len(challengeResp.TLS.VerifiedChains) == 0 {
		drainAuthResponse(challengeResp)
		return nil, errors.New("NTLM requires a challenge on a verified TLS connection")
	}
	_, encoded := authChallenge(challengeResp.Header, scheme)
	challenge, err := parseNTLMChallenge(encoded)
	drainAuthResponse(challengeResp)
	if err != nil {
		return nil, err
	}
	username := rt.creds.Username
	if rt.creds.Domain != "" {
		username = rt.creds.Domain + "\\" + username
	}
	auth, err := rt.authenticateMessage(challenge, challengeResp, username)
	if err != nil {
		return nil, fmt.Errorf("create NTLM authenticate message: %w", err)
	}

	final := requestWithBody(req, body)
	setAuthToken(final, scheme, auth)
	resp, _, err := authRoundTrip(rt.base, final, conn)
	return resp, err
}

func parseNTLMChallenge(encoded string) ([]byte, error) {
	challenge, err := base64.StdEncoding.DecodeString(encoded)
	const ntlmSignature = "NTLMSSP\x00"
	const fixedChallengeSize = 48
	if err != nil || len(challenge) < fixedChallengeSize ||
		string(challenge[:len(ntlmSignature)]) != ntlmSignature ||
		binary.LittleEndian.Uint32(challenge[len(ntlmSignature):]) != 2 {
		return nil, errors.New("invalid NTLM challenge header")
	}
	return challenge, nil
}

func (rt *ntlmRoundTripper) authenticateMessage(challenge []byte, resp *http.Response, username string) ([]byte, error) {
	if err := validateNTLMTargetInfo(challenge, rt.enableCBT); err != nil {
		return nil, err
	}
	if !rt.enableCBT {
		return ntlmssp.NewAuthenticateMessage(challenge, username, rt.creds.Password, nil)
	}
	if resp.TLS == nil || len(resp.TLS.PeerCertificates) == 0 || len(resp.TLS.VerifiedChains) == 0 {
		return nil, errors.New("NTLM channel binding requires a verified TLS peer certificate")
	}
	binding, err := gssapi.NewChannelBindingTLSServerEndPointFromState(resp.TLS)
	if err != nil {
		return nil, fmt.Errorf("derive NTLM TLS channel binding: %w", err)
	}
	cb := &ntlmcbt.GSSChannelBindings{ApplicationData: binding.ApplicationData}
	return ntlmcbt.NewNegotiator(cb).ChallengeResponse(challenge, username, rt.creds.Password)
}

// Both TargetInfo and the complete NTLMv2 response use 16-bit lengths.
// Check the response size before the provider serializes either field.
func validateNTLMTargetInfo(challenge []byte, binding bool) error {
	const minHeaderSize = 48
	const responseOverhead = 16 + 28 + 4 // proof, fixed client challenge and reserved bytes
	const bindingFieldSize = 4 + 16      // AV header and channel binding
	if len(challenge) < minHeaderSize {
		return errors.New("incomplete NTLM challenge")
	}
	length := int(binary.LittleEndian.Uint16(challenge[40:42]))
	if length == 0 && !binding {
		return nil
	}
	limit := math.MaxUint16 - responseOverhead
	if binding {
		limit -= bindingFieldSize
	}
	offset := uint64(binary.LittleEndian.Uint32(challenge[44:48]))
	if length < 4 || length > limit || offset < minHeaderSize || offset+uint64(length) > uint64(len(challenge)) {
		return errors.New("invalid NTLM target information")
	}
	if err := validateTargetPairs(challenge[offset : offset+uint64(length)]); err != nil {
		return err
	}
	if !binding {
		return nil
	}
	// Rewriting TargetInfo must preserve the position of TargetName.
	nameLength := binary.LittleEndian.Uint16(challenge[12:14])
	nameOffset := uint64(binary.LittleEndian.Uint32(challenge[16:20]))
	if nameLength > 0 && (nameOffset < minHeaderSize || nameOffset+uint64(nameLength) > offset) {
		return errors.New("invalid NTLM target name for channel binding")
	}
	return nil
}

func validateTargetPairs(data []byte) error {
	for len(data) >= 4 {
		id := binary.LittleEndian.Uint16(data)
		size := int(binary.LittleEndian.Uint16(data[2:]))
		data = data[4:]
		if id == 0 && size == 0 && len(data) == 0 {
			return nil
		}
		// MsvAvTimestamp is copied into the fixed-width client challenge.
		if id == 0 || size > len(data) || (id == 7 && size != 8) {
			break
		}
		data = data[size:]
	}
	return errors.New("invalid NTLM target information fields")
}

func (rt *ntlmRoundTripper) CloseIdleConnections() {
	closeIdleConnections(rt.base)
}
