package auth

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"

	"github.com/go-krb5/krb5/gssapi"

	"github.com/smnsjas/go-psrp/wsman/transport"
)

const maxNegotiateRetries = 5

// NegotiateAuth implements HTTP authentication using a pluggable SecurityProvider.
type NegotiateAuth struct {
	provider SecurityProvider
	mu       sync.Mutex
	used     bool
}

// NewNegotiateAuth creates an authenticator that takes ownership of provider.
func NewNegotiateAuth(provider SecurityProvider) *NegotiateAuth {
	return &NegotiateAuth{provider: provider}
}

// Name returns the scheme name.
func (a *NegotiateAuth) Name() string {
	return authScheme(a.provider)
}

// Transport consumes the provider and wraps base with connection-scoped authentication.
func (a *NegotiateAuth) Transport(base http.RoundTripper) http.RoundTripper {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.used {
		return &negotiateRoundTripper{closed: true}
	}
	a.used = true
	return &negotiateRoundTripper{
		base:     connectionAuthTransport(base),
		provider: a.provider,
		gate:     make(chan struct{}, 1),
	}
}

type negotiateRoundTripper struct {
	base     http.RoundTripper
	provider SecurityProvider
	gate     chan struct{}
	closed   bool
	invalid  bool
	conn     net.Conn
	origin   string
}

type contextKey string

// ContextKeyChannelBindings is the context key for the TLS certificate hash.
const ContextKeyChannelBindings = contextKey("ChannelBindings")
const tlsChannelBindingKey = contextKey("TLSChannelBinding")
const verifiedTLSContextKey = contextKey("VerifiedTLS")

const (
	winrmBoundary         = "Encrypted Boundary"
	winrmProtocol         = "application/HTTP-SPNEGO-session-encrypted"
	winrmKerberosProtocol = "application/HTTP-Kerberos-session-encrypted"
)

func (rt *negotiateRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if rt.requiresVerifiedTLS() {
		if err := requireVerifiedTLS(req, rt.base); err != nil {
			return nil, err
		}
	}
	body, err := requestBody(req)
	if err != nil {
		return nil, err
	}
	if rt.gate == nil {
		return nil, net.ErrClosed
	}
	select {
	case rt.gate <- struct{}{}:
		defer func() { <-rt.gate }()
	case <-req.Context().Done():
		return nil, req.Context().Err()
	}
	if rt.closed || rt.invalid {
		return nil, net.ErrClosed
	}
	if err := req.Context().Err(); err != nil {
		return nil, err
	}
	if err := rt.bindOrigin(req); err != nil {
		return nil, err
	}

	resp, err := rt.exchange(req, body)
	if errors.Is(err, errAuthenticationConnectionChanged) && !rt.invalid {
		// The transport rejected the replacement connection before it wrote
		// the request. Authenticate on a fresh connection and try it once.
		return rt.exchange(req, body)
	}
	return resp, err
}

func (rt *negotiateRoundTripper) bindOrigin(req *http.Request) error {
	origin := req.URL.Scheme + "://" + req.URL.Host
	if rt.origin != "" && rt.origin != origin {
		return errors.New("cannot reuse authentication transport for a different origin")
	}
	if req.URL.Scheme != schemeHTTP && req.URL.Scheme != schemeHTTPS {
		return errors.New("negotiate requires HTTP or HTTPS")
	}
	rt.origin = origin
	return nil
}

func authScheme(provider SecurityProvider) string {
	if named, ok := provider.(interface{ authScheme() string }); ok {
		return named.authScheme()
	}
	return schemeNegotiate
}

func (rt *negotiateRoundTripper) requiresVerifiedTLS() bool {
	policy, ok := rt.provider.(interface{ requiresVerifiedTLS() bool })
	return ok && policy.requiresVerifiedTLS()
}

func (rt *negotiateRoundTripper) exchange(req *http.Request, body []byte) (*http.Response, error) {
	scheme, protocol := authScheme(rt.provider), winrmProtocol
	if scheme == "Kerberos" {
		protocol = winrmKerberosProtocol
	}
	if !rt.provider.Complete() {
		resp, err := rt.authenticate(req, scheme)
		if err != nil || resp != nil {
			rt.invalidate()
			return resp, err
		}
	}

	if req.URL.Scheme == schemeHTTP {
		return rt.sendProtected(req, body, protocol)
	}
	resp, _, err := authRoundTrip(rt.base, requestWithBody(req, body), rt.conn)
	if err != nil || resp.StatusCode == http.StatusUnauthorized {
		rt.invalidate()
	}
	return resp, err
}

func (rt *negotiateRoundTripper) authenticate(req *http.Request, scheme string) (*http.Response, error) {
	var outgoing []byte
	var firstTokenPeer *tls.ConnectionState
	ctx := context.WithValue(req.Context(), ContextKeyIsHTTPS, req.URL.Scheme == schemeHTTPS)
	for attempt := 0; attempt < maxNegotiateRetries; attempt++ {
		// Authenticate using empty requests. An application request is sent
		// once there is a mutually authenticated context on this connection.
		probe := requestWithBody(req.WithContext(ctx), nil)
		if len(outgoing) > 0 {
			setAuthToken(probe, scheme, outgoing)
		}
		resp, conn, err := authRoundTripWithPeer(rt.base, probe, rt.conn, firstTokenPeer)
		firstTokenPeer = nil
		if err != nil {
			return nil, err
		}
		rt.conn = conn
		offered, encoded := authChallenge(resp.Header, scheme)

		if resp.StatusCode != http.StatusUnauthorized {
			return rt.finishAuthentication(ctx, resp, scheme, encoded, len(outgoing) != 0)
		}

		if offered == "" || (attempt > 0 && encoded == "") {
			return resp, nil
		}
		drainAuthResponse(resp)
		ctx, err = rt.challengeContext(ctx, resp.TLS, conn)
		if err != nil {
			return nil, err
		}
		incoming, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			return nil, fmt.Errorf("decode %s challenge: %w", scheme, err)
		}
		outgoing, _, err = rt.provider.Step(ctx, incoming)
		if err != nil {
			return nil, fmt.Errorf("%s authentication step: %w", scheme, err)
		}
		if len(outgoing) == 0 {
			return nil, fmt.Errorf("%s produced no response to the authentication challenge", scheme)
		}
		if attempt == 0 && len(incoming) == 0 {
			// A bare challenge carries no security context. If the server
			// closes its probe connection, begin on a fresh socket with the
			// original channel binding. All later legs are connection-bound.
			rt.conn = nil
			firstTokenPeer = resp.TLS
		}
	}
	return nil, fmt.Errorf("%s authentication failed after %d attempts", scheme, maxNegotiateRetries)
}

func (rt *negotiateRoundTripper) finishAuthentication(ctx context.Context, resp *http.Response, scheme, encoded string, sentToken bool) (*http.Response, error) {
	if resp.StatusCode == http.StatusForbidden || (resp.StatusCode >= 300 && resp.StatusCode < 400) {
		return resp, nil
	}
	drainAuthResponse(resp)
	if !rt.provider.Complete() && sentToken && encoded != "" {
		if err := rt.provider.ProcessResponse(ctx, scheme+" "+encoded); err != nil {
			return nil, fmt.Errorf("verify final %s token: %w", scheme, err)
		}
	}
	if !sentToken || !rt.provider.Complete() {
		return nil, fmt.Errorf("%s authentication did not complete", scheme)
	}
	return nil, nil
}

func (rt *negotiateRoundTripper) challengeContext(ctx context.Context, tlsState *tls.ConnectionState, conn net.Conn) (context.Context, error) {
	verified := tlsState != nil && len(tlsState.VerifiedChains) > 0 && conn != nil
	if rt.requiresVerifiedTLS() && !verified {
		return nil, errors.New("expected a verified TLS connection for the Negotiate challenge")
	}
	if tlsState == nil {
		return ctx, nil
	}
	if conn == nil {
		return nil, errors.New("cannot bind authentication to the TLS connection")
	}
	binding, err := gssapi.NewChannelBindingTLSServerEndPointFromState(tlsState)
	if err != nil {
		return nil, fmt.Errorf("derive TLS channel binding: %w", err)
	}
	ctx = context.WithValue(ctx, tlsChannelBindingKey, binding)
	ctx = context.WithValue(ctx, verifiedTLSContextKey, verified)
	return context.WithValue(ctx, ContextKeyChannelBindings,
		bytes.TrimPrefix(binding.ApplicationData, []byte("tls-server-end-point:"))), nil
}

func (rt *negotiateRoundTripper) sendProtected(req *http.Request, data []byte, protocol string) (*http.Response, error) {
	// Windows SSPI can encrypt in place. Preserve the original SOAP body
	// for a connection change detected before any request bytes are sent.
	encrypted, err := rt.provider.Wrap(bytes.Clone(data))
	if err != nil {
		rt.invalidate()
		return nil, fmt.Errorf("encrypt request body: %w", err)
	}
	body, contentType := wrapWinRMMultipart(encrypted, len(data), protocol)
	sealedReq := requestWithBody(req, body)
	sealedReq.Header.Set(headerContentType, contentType)

	resp, _, err := authRoundTrip(rt.base, sealedReq, rt.conn)
	if err != nil {
		rt.invalidate()
		return nil, err
	}
	mediaType, _, _ := mime.ParseMediaType(resp.Header.Get(headerContentType))
	if mediaType != "multipart/encrypted" {
		_ = resp.Body.Close()
		rt.invalidate()
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return nil, errors.New("received an unprotected success response on a protected WinRM connection")
		}
		// Preserve the HTTP status. Unprotected error bodies cannot represent
		// authenticated SOAP faults or establish a command's outcome.
		resp.Body = http.NoBody
		resp.ContentLength = 0
		return resp, nil
	}
	if err := rt.decryptResponse(resp, protocol); err != nil {
		rt.invalidate()
		return nil, err
	}
	return resp, nil
}

func (rt *negotiateRoundTripper) decryptResponse(resp *http.Response, protocol string) error {
	body, err := transport.ReadResponseBody(resp, transport.MaxWireResponseSize)
	_ = resp.Body.Close()
	if err != nil {
		return fmt.Errorf("read encrypted response: %w", err)
	}
	_, params, err := mime.ParseMediaType(resp.Header.Get(headerContentType))
	if err != nil || !strings.EqualFold(params["protocol"], protocol) || params["boundary"] != winrmBoundary {
		return errors.New("invalid encrypted WinRM response content type")
	}
	payload, err := unwrapWinRMMultipart(body)
	if err != nil {
		return err
	}
	decrypted, err := rt.provider.Unwrap(payload)
	if err != nil {
		return fmt.Errorf("decrypt response body: %w", err)
	}
	if len(decrypted) > transport.MaxEnvelopeSize {
		return transport.ErrResponseTooLarge
	}
	resp.Body = io.NopCloser(bytes.NewReader(decrypted))
	resp.ContentLength = int64(len(decrypted))
	resp.Header.Set("Content-Length", strconv.Itoa(len(decrypted)))
	resp.Header.Set(headerContentType, transport.ContentTypeSOAP)
	return nil
}

func (rt *negotiateRoundTripper) invalidate() {
	rt.CloseIdleConnections()
	rt.conn = nil
	if resetter, ok := rt.provider.(interface{ reset() error }); ok {
		if resetter.reset() == nil {
			return
		}
	}
	rt.invalid = true
}

func (rt *negotiateRoundTripper) CloseIdleConnections() {
	closeIdleConnections(rt.base)
}

func (rt *negotiateRoundTripper) Close() error {
	if rt.gate == nil {
		return nil
	}
	rt.gate <- struct{}{}
	defer func() { <-rt.gate }()
	if rt.closed {
		return nil
	}
	rt.closed = true
	rt.conn = nil
	rt.CloseIdleConnections()
	return rt.provider.Close()
}

// MS-WSMV puts the binary data directly after the part header. A MIME
// writer would insert an empty line that some WinRM servers reject.
func wrapWinRMMultipart(encrypted []byte, originalLen int, protocol string) ([]byte, string) {
	body := bytes.NewBuffer(make([]byte, 0, len(encrypted)+300))
	fmt.Fprintf(body, "--%s\r\nContent-Type: %s\r\nOriginalContent: type=%s;Length=%d\r\n",
		winrmBoundary, protocol, transport.ContentTypeSOAP, originalLen)
	fmt.Fprintf(body, "--%s\r\nContent-Type: application/octet-stream\r\n", winrmBoundary)
	body.Write(encrypted)
	fmt.Fprintf(body, "--%s--\r\n", winrmBoundary)
	contentType := fmt.Sprintf("multipart/encrypted;protocol=%q;boundary=%q", protocol, winrmBoundary)
	return body.Bytes(), contentType
}

func unwrapWinRMMultipart(body []byte) ([]byte, error) {
	line, rest, ok := bytes.Cut(body, []byte("\r\n"))
	if !ok || !isWinRMBoundary(line) {
		return nil, errors.New("encrypted WinRM response is missing its opening boundary")
	}
	metadataStart := len(rest)
	for {
		line, rest, ok = bytes.Cut(rest, []byte("\r\n"))
		if !ok || metadataStart-len(rest) > 64<<10 {
			return nil, errors.New("encrypted WinRM response is missing its binary part")
		}
		if isWinRMBoundary(line) {
			break
		}
	}
	line, data, ok := bytes.Cut(rest, []byte("\r\n"))
	if !ok || !bytes.EqualFold(bytes.TrimSpace(line), []byte("Content-Type: application/octet-stream")) {
		return nil, errors.New("invalid encrypted WinRM binary part header")
	}
	data = bytes.TrimPrefix(data, []byte("\r\n"))
	data = bytes.TrimSuffix(data, []byte("\r\n"))
	data, ok = bytes.CutSuffix(data, []byte(winrmBoundary+"--"))
	if ok {
		data, ok = bytes.CutSuffix(bytes.TrimRight(data, " \t"), []byte("--"))
	}
	if !ok {
		return nil, errors.New("encrypted WinRM response is missing its closing boundary")
	}
	return data, nil
}

func isWinRMBoundary(line []byte) bool {
	return bytes.HasPrefix(line, []byte("--")) && string(bytes.TrimSpace(line[2:])) == winrmBoundary
}
