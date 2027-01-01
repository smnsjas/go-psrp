package transport

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ErrUnauthorized is returned when the server responds with 401 Unauthorized.
// Use errors.Is(err, ErrUnauthorized) to check for authentication failures.
var ErrUnauthorized = errors.New("transport: authentication failed (401 Unauthorized)")

// ErrResponseTooLarge indicates that a WSMan response exceeded its size limit.
var ErrResponseTooLarge = errors.New("transport: response body exceeds size limit")

// HTTPStatusError is a response status outside the successful HTTP range.
// Its message excludes the server-supplied body.
type HTTPStatusError struct {
	StatusCode int
}

func (e *HTTPStatusError) Error() string {
	return fmt.Sprintf("transport: HTTP %d %s", e.StatusCode, http.StatusText(e.StatusCode))
}

func (e *HTTPStatusError) Is(target error) bool {
	return target == ErrUnauthorized && e.StatusCode == http.StatusUnauthorized
}

const (
	// ContentTypeSOAP is the content type for SOAP 1.2 messages.
	ContentTypeSOAP = "application/soap+xml;charset=UTF-8"

	// DefaultTimeout covers the default 60-second WSMan operation plus network delay.
	DefaultTimeout = 65 * time.Second

	// MaxWireResponseSize bounds the encrypted response envelope before decoding.
	MaxWireResponseSize = 20 << 20

	// MaxEnvelopeSize bounds the response SOAP envelope after decoding.
	MaxEnvelopeSize = 16 << 20
)

var insecureSkipVerifyWarnOnce sync.Once

// ReadResponseBody reads at most limit+1 bytes to detect oversized responses.
// The caller owns resp.Body.
func ReadResponseBody(resp *http.Response, limit int64) ([]byte, error) {
	if resp.ContentLength > limit {
		return nil, ErrResponseTooLarge
	}
	// Leave room for the overflow probe even when limit is MaxInt64.
	r := io.LimitReader(resp.Body, min(limit, math.MaxInt64-1)+1)
	body, err := readBody(r, resp.ContentLength)
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > limit {
		return nil, ErrResponseTooLarge
	}
	return body, nil
}

func readBody(r io.Reader, length int64) ([]byte, error) {
	// Preallocate only for ordinary WinRM envelopes. Keep the streaming
	// path for unknown lengths and large, untrusted size declarations.
	if length < bytes.MinRead || length > 512<<10 {
		return io.ReadAll(r)
	}
	// ReadFrom needs MinRead bytes of spare capacity to probe for EOF.
	var buf bytes.Buffer
	buf.Grow(int(length) + bytes.MinRead)
	_, err := buf.ReadFrom(r)
	return buf.Bytes(), err
}

// HTTPTransport handles HTTP/HTTPS communication for WSMan.
type HTTPTransport struct {
	client    *http.Client
	proxyErr  error
	closed    atomic.Bool
	closeOnce sync.Once
	closeErr  error
}

// HTTPTransportOption configures an HTTPTransport.
type HTTPTransportOption func(*HTTPTransport)

// NewHTTPTransport creates a new HTTP transport with the given options.
func NewHTTPTransport(opts ...HTTPTransportOption) *HTTPTransport {
	t := &HTTPTransport{
		client: &http.Client{
			Timeout: DefaultTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
			Transport: &http.Transport{
				Proxy: http.ProxyFromEnvironment,
				TLSClientConfig: &tls.Config{
					// MinVersion: TLS 1.2 for compatibility with older Windows servers
					// MaxVersion: Not set - allows TLS 1.3 (Go default)
					// CipherSuites: Not set for TLS 1.3 - Go manages secure defaults
					// For TLS 1.2, Go defaults to secure cipher suites
					MinVersion: tls.VersionTLS12,
				},
				// NTLM requires persistent connections for the handshake
				DisableKeepAlives: false,
				// Disable HTTP/2 - SPNEGO/Kerberos auth can have issues with HTTP/2 multiplexing
				ForceAttemptHTTP2: false,
				// Increase connection limits for concurrent command execution
				// We need enough connections to support high concurrency (e.g. 50 threads)
				MaxIdleConns:        100,
				MaxIdleConnsPerHost: 50,
				MaxConnsPerHost:     50,
				// Longer idle timeout for NTLM sessions
				IdleConnTimeout: 90 * time.Second,
			},
		},
	}

	for _, opt := range opts {
		opt(t)
	}

	return t
}

// WithTimeout sets the HTTP client timeout.
func WithTimeout(d time.Duration) HTTPTransportOption {
	return func(t *HTTPTransport) {
		t.client.Timeout = d
	}
}

// WithInsecureSkipVerify configures TLS to skip certificate verification.
// WARNING: Only use this for testing. Never use in production.
func WithInsecureSkipVerify(skip bool) HTTPTransportOption {
	return func(t *HTTPTransport) {
		if skip {
			insecureSkipVerifyWarnOnce.Do(func() {
				fmt.Fprintf(os.Stderr, "WARNING: TLS certificate verification disabled. This is insecure and should only be used for testing.\n")
			})
		}
		transport := t.ensureHTTPTransport()
		if transport.TLSClientConfig == nil {
			transport.TLSClientConfig = &tls.Config{
				MinVersion: tls.VersionTLS12,
			}
		}
		transport.TLSClientConfig.InsecureSkipVerify = skip // #nosec G402 -- explicit opt-in testing option, warned at configuration time
	}
}

// WithTLSConfig copies cfg, enforcing HTTP/1.1 and a minimum of TLS 1.2.
// A nil configuration selects the verified TLS defaults.
func WithTLSConfig(cfg *tls.Config) HTTPTransportOption {
	return func(t *HTTPTransport) {
		local := cfg.Clone()
		if local == nil {
			local = &tls.Config{}
		}
		local.MinVersion = max(local.MinVersion, tls.VersionTLS12)
		local.NextProtos = []string{"http/1.1"}
		t.ensureHTTPTransport().TLSClientConfig = local
	}
}

// WithProxy sets the proxy URL for the transport.
// Supports HTTP and HTTPS proxies (e.g., "http://proxy.corp.com:8080").
// Special values:
//   - Empty string: uses environment variables (HTTP_PROXY, HTTPS_PROXY, NO_PROXY)
//   - "direct": bypasses proxy entirely (ignores environment variables)
func WithProxy(proxyURL string) HTTPTransportOption {
	return func(t *HTTPTransport) {
		t.ensureHTTPTransport().Proxy, t.proxyErr = proxyFunc(proxyURL)
	}
}

// ValidateProxyURL checks whether a URL is supported by WithProxy.
func ValidateProxyURL(proxyURL string) error {
	_, err := proxyFunc(proxyURL)
	return err
}

func proxyFunc(proxyURL string) (func(*http.Request) (*url.URL, error), error) {
	switch proxyURL {
	case "":
		return http.ProxyFromEnvironment, nil
	case "direct":
		return nil, nil
	}

	parsed, err := parseProxyOrigin(proxyURL)
	if err != nil {
		return nil, err
	}
	return http.ProxyURL(parsed), nil
}

func parseProxyOrigin(proxyURL string) (*url.URL, error) {
	invalid := errors.New("transport: invalid proxy URL, expected an HTTP or HTTPS proxy origin")
	parsed, err := url.Parse(proxyURL)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") ||
		parsed.Hostname() == "" || strings.HasSuffix(parsed.Host, ":") ||
		(parsed.Path != "" && parsed.Path != "/") ||
		parsed.ForceQuery || parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, invalid
	}
	if port := parsed.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return nil, invalid
		}
	}
	return parsed, nil
}

// ensureHTTPTransport ensures the client has an *http.Transport.
func (t *HTTPTransport) ensureHTTPTransport() *http.Transport {
	if t.client.Transport == nil {
		t.client.Transport = &http.Transport{}
	}
	transport, ok := t.client.Transport.(*http.Transport)
	if !ok {
		transport = &http.Transport{}
		t.client.Transport = transport
	}
	return transport
}

// Post sends a SOAP request and returns the response body.
func (t *HTTPTransport) Post(ctx context.Context, url string, body []byte) ([]byte, error) {
	data, _, err := t.PostWithStatus(ctx, url, body)
	return data, err
}

// PostWithStatus also returns the HTTP status code, or zero if no response
// was received. This distinguishes No Content from an empty SOAP envelope.
func (t *HTTPTransport) PostWithStatus(ctx context.Context, url string, body []byte) ([]byte, int, error) {
	if t.closed.Load() {
		return nil, 0, net.ErrClosed
	}
	if t.proxyErr != nil {
		return nil, 0, t.proxyErr
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, 0, fmt.Errorf("transport: failed to create request: %w", err)
	}

	req.Header.Set("Content-Type", ContentTypeSOAP)

	resp, err := t.client.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("transport: request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	status := resp.StatusCode
	if status < 200 || (status >= 300 && status < 400) ||
		status == http.StatusUnauthorized || status == http.StatusForbidden {
		return nil, status, &HTTPStatusError{StatusCode: status}
	}
	respBody, err := ReadResponseBody(resp, MaxEnvelopeSize)
	if err != nil {
		return nil, status, fmt.Errorf("transport: failed to read response: %w", err)
	}
	if status >= 400 {
		return respBody, status, &HTTPStatusError{StatusCode: status}
	}

	return respBody, status, nil
}

// Client returns the underlying HTTP client for configuration before first use.
// Direct calls to Client().Do bypass the request and response checks in Post.
func (t *HTTPTransport) Client() *http.Client {
	return t.client
}

// CloseIdleConnections closes any idle connections in the transport.
// This is useful to force a fresh NTLM handshake for subsequent requests.
func (t *HTTPTransport) CloseIdleConnections() {
	t.client.CloseIdleConnections()
}

// StopRequests permanently rejects new requests without releasing resources
// that an in-flight authentication exchange may still be using.
func (t *HTTPTransport) StopRequests() {
	t.closed.Store(true)
}

// Close closes idle connections and releases resources owned by authentication.
func (t *HTTPTransport) Close() error {
	t.closeOnce.Do(func() {
		t.StopRequests()
		if closer, ok := t.client.Transport.(io.Closer); ok {
			t.closeErr = closer.Close()
		}
		t.CloseIdleConnections()
	})
	return t.closeErr
}
