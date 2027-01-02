package auth

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/smnsjas/go-psrp/wsman/transport"
)

const (
	testNegotiateScheme     = "Negotiate"
	testNegotiateToken      = testNegotiateScheme + " dG9rZW4="
	testKerberosScheme      = "Kerberos"
	testKerberosToken       = testKerberosScheme + " dG9rZW4="
	testChallengeHeader     = "Www-Authenticate"
	testAuthorizationHeader = "Authorization"
	testContentTypeHeader   = "Content-Type"
	testSOAPRequest         = "<request/>"
	testProtectedRequest    = "protected request"
)

type MockSecurityProvider struct {
	CompleteState bool
	FinalError    error
	ResetError    error
	Steps         int
	Wraps         int
	Unwraps       int
	Closes        int
}

func (m *MockSecurityProvider) Step(_ context.Context, _ []byte) ([]byte, bool, error) {
	m.Steps++
	return []byte("token"), true, nil
}

func (m *MockSecurityProvider) Wrap([]byte) ([]byte, error) {
	if !m.CompleteState {
		return nil, errors.New("incomplete handshake")
	}
	m.Wraps++
	return []byte(testProtectedRequest), nil
}

func (m *MockSecurityProvider) Unwrap(data []byte) ([]byte, error) {
	m.Unwraps++
	return data, nil
}

func (m *MockSecurityProvider) Close() error {
	m.Closes++
	return nil
}

func (m *MockSecurityProvider) Complete() bool {
	return m.CompleteState
}

func (m *MockSecurityProvider) reset() error {
	m.CompleteState = false
	return m.ResetError
}

func (m *MockSecurityProvider) ProcessResponse(_ context.Context, _ string) error {
	if m.FinalError != nil {
		return m.FinalError
	}
	m.CompleteState = true
	return nil
}

func TestNegotiateAuth_Name(t *testing.T) {
	auth := NewNegotiateAuth(&MockSecurityProvider{})
	if auth.Name() != testNegotiateScheme {
		t.Errorf("Name() = %s; want Negotiate", auth.Name())
	}
}

// MockRoundTripper captures requests and returns canned responses.
type MockRoundTripper struct {
	RoundTripFunc func(req *http.Request) (*http.Response, error)
	IdleCloses    int
}

func (m *MockRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if m.RoundTripFunc != nil {
		return m.RoundTripFunc(req)
	}
	return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
}

func (m *MockRoundTripper) CloseIdleConnections() {
	m.IdleCloses++
}

type kerberosTestProvider struct{ *MockSecurityProvider }

func (*kerberosTestProvider) authScheme() string { return testKerberosScheme }

func TestKerberosChallengeContinuation(t *testing.T) {
	const soap = "<request>é</request>"
	provider := &kerberosTestProvider{&MockSecurityProvider{}}
	probes := []struct {
		auth, challenge string
		status          int
	}{
		{"", testKerberosScheme, http.StatusUnauthorized},
		{testKerberosToken, testKerberosToken, http.StatusUnauthorized},
		{testKerberosToken, testKerberosToken, http.StatusOK},
	}
	var calls int
	base := &MockRoundTripper{RoundTripFunc: func(req *http.Request) (*http.Response, error) {
		defer func() { _ = req.Body.Close() }()
		calls++
		body, err := io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}
		auth := req.Header.Get(testAuthorizationHeader)
		if calls <= len(probes) {
			probe := probes[calls-1]
			if auth != probe.auth || len(body) != 0 {
				t.Fatalf("wrong authorization or nonempty body on probe %d", calls)
			}
			return &http.Response{
				StatusCode: probe.status,
				Header:     http.Header{testChallengeHeader: {probe.challenge}},
				Body:       http.NoBody,
			}, nil
		}
		want, ct := wrapWinRMMultipart([]byte(testProtectedRequest), len(soap), winrmKerberosProtocol)
		if auth != "" || req.Header.Get(testContentTypeHeader) != ct || req.ContentLength != int64(len(want)) || string(body) != string(want) {
			t.Fatal("expected a fixed-length Kerberos-protected SOAP request after authentication")
		}
		wire, ct := wrapWinRMMultipart([]byte("<reply/>"), 8, winrmKerberosProtocol)
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{testContentTypeHeader: {ct}},
			Body:       io.NopCloser(strings.NewReader(string(wire))),
		}, nil
	}}
	req, _ := http.NewRequest(http.MethodPost, "http://example.test", strings.NewReader(soap))
	resp, err := NewNegotiateAuth(provider).Transport(base).RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if calls != 4 || provider.Steps != 2 || provider.Wraps != 1 || provider.Unwraps != 1 {
		t.Fatalf("got %d calls with provider %+v", calls, provider.MockSecurityProvider)
	}
}

func TestNegotiateRoundTripHandshakeAndProtection(t *testing.T) {
	finalErr := errors.New("invalid final token")
	for _, test := range []struct {
		name            string
		final           string
		finalError      error
		encrypted       bool
		expectedCalls   int
		expectedUnwraps int
		wantError       bool
	}{
		{name: "missing final token", expectedCalls: 2, wantError: true},
		{name: "failed mutual authentication", final: testNegotiateToken, finalError: finalErr, expectedCalls: 2, wantError: true},
		{name: "unprotected success", final: testNegotiateToken, expectedCalls: 3, wantError: true},
		{name: "protected success", final: testNegotiateToken, encrypted: true, expectedCalls: 3, expectedUnwraps: 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			provider := &MockSecurityProvider{FinalError: test.finalError}
			requests := 0
			base := &MockRoundTripper{RoundTripFunc: func(req *http.Request) (*http.Response, error) {
				requests++
				return negotiateHandshakeReply(t, req, requests, test.final, test.encrypted)
			}}

			rt := NewNegotiateAuth(provider).Transport(base)
			req, _ := http.NewRequest("POST", "http://example.com", strings.NewReader(testSOAPRequest))
			req.ContentLength = -1
			resp, err := rt.RoundTrip(req)
			if (err != nil) != test.wantError {
				t.Fatalf("RoundTrip() error = %v, want error = %t", err, test.wantError)
			}
			if test.finalError != nil && !errors.Is(err, test.finalError) {
				t.Fatalf("finalization error was lost: %v", err)
			}
			if requests != test.expectedCalls || provider.Wraps != requests-2 || provider.Unwraps != test.expectedUnwraps {
				t.Fatalf("requests, wraps, unwraps = %d, %d, %d", requests, provider.Wraps, provider.Unwraps)
			}
			if resp != nil {
				defer func() { _ = resp.Body.Close() }()
				if ct := resp.Header.Get(testContentTypeHeader); ct != transport.ContentTypeSOAP {
					t.Fatalf("decoded content-type = %q", ct)
				}
			}
		})
	}
}

func negotiateHandshakeReply(t *testing.T, req *http.Request, requests int, finalToken string, encrypted bool) (*http.Response, error) {
	t.Helper()
	defer func() { _ = req.Body.Close() }()
	body, err := io.ReadAll(req.Body)
	if err != nil {
		t.Fatal(err)
	}
	auth := req.Header.Get(testAuthorizationHeader)
	if req.ContentLength != int64(len(body)) {
		t.Fatalf("request %d content length = %d, want %d", requests, req.ContentLength, len(body))
	}
	switch requests {
	case 1:
		if len(body) != 0 || auth != "" {
			t.Fatalf("initial probe carried body or credentials")
		}
		return &http.Response{
			StatusCode: http.StatusUnauthorized,
			Header:     http.Header{testChallengeHeader: {"Basic realm=\"local, test\", Negotiate"}},
			Body:       http.NoBody,
		}, nil
	case 2:
		if len(body) != 0 || auth != testNegotiateToken {
			t.Fatalf("authentication request = %q, %q", body, auth)
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{testChallengeHeader: {finalToken}},
			Body:       http.NoBody,
		}, nil
	case 3:
		if auth != "" {
			t.Fatal("unexpected authorization after authentication completed")
		}
		if !strings.Contains(string(body), testProtectedRequest) || strings.Contains(string(body), testSOAPRequest) {
			t.Fatalf("expected a sealed request, got %q", body)
		}
		if encrypted {
			wire, ct := wrapWinRMMultipart([]byte("<reply/>"), 8, winrmProtocol)
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{testContentTypeHeader: {ct}},
				Body:       io.NopCloser(strings.NewReader(string(wire))),
			}, nil
		}
		return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
	default:
		t.Fatalf("unexpected request %d", requests)
		return nil, errors.New("unexpected request")
	}
}

func TestNegotiateRoundTrip_MaxRetries(t *testing.T) {
	provider := &MockSecurityProvider{}
	base := &MockRoundTripper{
		RoundTripFunc: func(req *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusUnauthorized,
				Header:     http.Header{testChallengeHeader: {testNegotiateToken}},
				Body:       http.NoBody,
			}, nil
		},
	}
	rt := NewNegotiateAuth(provider).Transport(base)
	req, _ := http.NewRequest("GET", "http://example.com", nil)
	if _, err := rt.RoundTrip(req); err == nil || !strings.Contains(err.Error(), "failed after 5 attempts") {
		t.Fatalf("RoundTrip() error = %v, want retry limit error", err)
	}
}

func TestNegotiateCloseReleasesProvider(t *testing.T) {
	base := &MockRoundTripper{}
	provider := &MockSecurityProvider{}
	rt := NewNegotiateAuth(provider).Transport(base).(*negotiateRoundTripper)
	if err := rt.Close(); err != nil {
		t.Fatal(err)
	}
	if err := rt.Close(); err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest("POST", "https://example.com", nil)
	if _, err := rt.RoundTrip(req); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("RoundTrip() after close error = %v", err)
	}
	if provider.Closes != 1 || base.IdleCloses != 1 {
		t.Fatalf("provider closes = %d, idle closes = %d", provider.Closes, base.IdleCloses)
	}
}

func TestNegotiateReauthenticatesOnReplacementConnection(t *testing.T) {
	var probes, applicationRequests atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if len(body) != 0 {
			applicationRequests.Add(1)
			w.WriteHeader(http.StatusOK)
			return
		}
		probes.Add(1)
		if r.Header.Get(testAuthorizationHeader) == "" {
			w.Header().Set(testChallengeHeader, testNegotiateScheme)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set(testChallengeHeader, testNegotiateToken)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	rt := NewNegotiateAuth(&MockSecurityProvider{}).Transport(server.Client().Transport).(*negotiateRoundTripper)
	defer func() { _ = rt.Close() }()
	for i := 0; i < 2; i++ {
		req, _ := http.NewRequest("POST", server.URL, strings.NewReader(testSOAPRequest))
		resp, err := rt.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		rt.CloseIdleConnections()
	}
	if p, r := probes.Load(), applicationRequests.Load(); p != 4 || r != 2 {
		t.Fatalf("authentication requests = %d, application requests = %d", p, r)
	}
}

func BenchmarkWrapWinRMMultipart(b *testing.B) {
	for _, size := range []int{1024, 64 << 10, 500 << 10} {
		b.Run(strconv.Itoa(size), func(b *testing.B) {
			payload := make([]byte, size)
			b.ReportAllocs()
			b.SetBytes(int64(size))
			for b.Loop() {
				wrapWinRMMultipart(payload, size, winrmProtocol)
			}
		})
	}
}

func TestNegotiateFailedProbeStopsBeforeSOAP(t *testing.T) {
	for _, status := range []int{http.StatusNoContent, http.StatusBadRequest, http.StatusInternalServerError} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			provider := &MockSecurityProvider{}
			calls := 0
			base := &MockRoundTripper{RoundTripFunc: func(req *http.Request) (*http.Response, error) {
				calls++
				resp, err := negotiateHandshakeReply(t, req, calls, testNegotiateToken, true)
				if calls == 2 {
					resp.StatusCode = status
					resp.Body = io.NopCloser(strings.NewReader("<fault/>"))
				}
				return resp, err
			}}
			rt := NewNegotiateAuth(provider).Transport(base)
			req, _ := http.NewRequest(http.MethodPost, "http://example.test", strings.NewReader(testSOAPRequest))
			resp, err := rt.RoundTrip(req)
			if resp != nil {
				defer func() { _ = resp.Body.Close() }()
			}
			if calls != 2 || provider.Wraps != 0 || provider.Complete() {
				t.Fatalf("failed probe allowed authentication or delivery (calls=%d wraps=%d)", calls, provider.Wraps)
			}
			if status == http.StatusNoContent {
				if err == nil {
					t.Fatal("unexpected success status accepted")
				}
			} else if err != nil || resp == nil || resp.StatusCode != status || resp.Body != http.NoBody {
				t.Fatalf("expected only HTTP status %d, got %v, %v", status, resp, err)
			}
		})
	}
}

// MS-WSMV 2.2.9.1 places the binary field immediately after the tab-prefixed header.
func TestWinRMMultipartWireFormat(t *testing.T) {
	const payload = "\x10\x00\x00\x00sealed\r\n"
	for _, protocol := range []string{winrmProtocol, winrmKerberosProtocol} {
		want := "--Encrypted Boundary\r\n\tContent-Type: " + protocol + "\r\n" +
			"\tOriginalContent: type=application/soap+xml;charset=UTF-8;Length=6\r\n" +
			"--Encrypted Boundary\r\n\tContent-Type: application/octet-stream\r\n" +
			payload + "--Encrypted Boundary--\r\n"
		body, contentType := wrapWinRMMultipart([]byte(payload), 6, protocol)
		if string(body) != want || contentType != "multipart/encrypted;protocol=\""+protocol+"\";boundary=\"Encrypted Boundary\"" {
			t.Errorf("unexpected WinRM framing for %s: %q, %q", protocol, contentType, body)
		}
	}
}

func TestUnwrapWinRMMultipartAcceptsWinRMBoundarySpacing(t *testing.T) {
	// MS-WSMV 4.5 shows a space between the dashes and the boundary.
	const body = "-- Encrypted Boundary\r\n\tOriginalContent: type=application/soap+xml;charset=UTF-16;Length=10\r\n" +
		"\tContent-Type: application/HTTP-SPNEGO-session-encrypted\r\n" +
		"-- Encrypted Boundary\r\n\tContent-Type: application/octet-stream\r\n\r\nsealed\r\n-- Encrypted Boundary--\r\n"
	msg, err := unwrapWinRMMultipart([]byte(body), winrmKerberosProtocol)
	if err != nil || string(msg.payload) != "\r\nsealed\r\n" || msg.length != 10 || msg.contentType != soapUTF16 {
		t.Fatalf("unwrap = %+v, %v", msg, err)
	}
}

func TestNegotiateRejectsInvalidProtectedResponse(t *testing.T) {
	const length = "Length=8"
	const wire = "--Encrypted Boundary\r\n\tContent-Type: application/HTTP-SPNEGO-session-encrypted\r\n" +
		"\tOriginalContent: type=application/soap+xml;charset=UTF-8;Length=8\r\n" +
		"--Encrypted Boundary\r\n\tContent-Type: application/octet-stream\r\n<reply/>--Encrypted Boundary--\r\n"
	const contentType = "multipart/encrypted;protocol=\"application/HTTP-SPNEGO-session-encrypted\";boundary=\"Encrypted Boundary\""
	for _, tc := range []struct {
		name, from, to string
		unwraps        int
	}{
		{"inner protocol", winrmProtocol, winrmKerberosProtocol, 0},
		{"missing metadata", "OriginalContent:", "Other:", 0},
		{"not SOAP", "application/soap+xml", "text/plain", 0},
		{"charset", "UTF-8", "ASCII", 0},
		{"negative length", length, "Length=-1", 0},
		{"duplicate length", length, "Length=8;Length=9", 0},
		{"oversized", length, "Length=" + strconv.Itoa(transport.MaxEnvelopeSize+1), 0},
		{"wrong length", length, "Length=7", 1},
		{"binary header", "application/octet-stream", "application/xml", 0},
		{"truncated", "Boundary--", "Boundary", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			provider := &MockSecurityProvider{CompleteState: true}
			base := &MockRoundTripper{RoundTripFunc: func(req *http.Request) (*http.Response, error) {
				_ = req.Body.Close()
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{testContentTypeHeader: {contentType}},
					Body:       io.NopCloser(strings.NewReader(strings.Replace(wire, tc.from, tc.to, 1))),
				}, nil
			}}
			rt := NewNegotiateAuth(provider).Transport(base)
			req, _ := http.NewRequest(http.MethodPost, "http://example.test", strings.NewReader(testSOAPRequest))
			_, err := rt.RoundTrip(req)
			if err == nil || provider.Complete() || provider.Unwraps != tc.unwraps {
				t.Fatalf("error = %v, complete = %t, unwraps = %d", err, provider.Complete(), provider.Unwraps)
			}
		})
	}
}

func TestNegotiateAcceptsClosedBareChallenge(t *testing.T) {
	for _, useTLS := range []bool{false, true} {
		name := "HTTP"
		if useTLS {
			name = "HTTPS"
		}
		t.Run(name, func(t *testing.T) {
			var probeConn, tokenConn atomic.Value
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				switch {
				case len(body) != 0:
					if r.RemoteAddr != tokenConn.Load() {
						t.Error("application request did not use the authenticated connection")
					}
					if !useTLS {
						wire, ct := wrapWinRMMultipart([]byte("<reply/>"), 8, winrmProtocol)
						w.Header().Set(testContentTypeHeader, ct)
						_, _ = w.Write(wire)
					}
				case r.Header.Get(testAuthorizationHeader) == "":
					probeConn.Store(r.RemoteAddr)
					w.Header().Set("Connection", "close")
					w.Header().Set(testChallengeHeader, testNegotiateScheme)
					w.WriteHeader(http.StatusUnauthorized)
				default:
					if r.RemoteAddr == probeConn.Load() {
						t.Error("server received the first token on the closed probe connection")
					}
					tokenConn.Store(r.RemoteAddr)
					w.Header().Set(testChallengeHeader, testNegotiateToken)
					w.WriteHeader(http.StatusOK)
				}
			})
			server := httptest.NewUnstartedServer(handler)
			if useTLS {
				server.StartTLS()
			} else {
				server.Start()
			}
			defer server.Close()
			rt := NewNegotiateAuth(&MockSecurityProvider{}).Transport(server.Client().Transport).(*negotiateRoundTripper)
			defer func() { _ = rt.Close() }()
			req, _ := http.NewRequest("POST", server.URL, strings.NewReader(testSOAPRequest))
			resp, err := rt.RoundTrip(req)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = resp.Body.Close() }()
			if probeConn.Load() == nil || tokenConn.Load() == nil {
				t.Fatal("server did not receive both authentication requests")
			}
		})
	}
}

func TestNegotiateDoesNotReplayAfterApplicationRequestWasRead(t *testing.T) {
	var applicationRequests atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if len(body) != 0 {
			applicationRequests.Add(1)
			conn, _, err := http.NewResponseController(w).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			_ = conn.Close()
			return
		}
		if r.Header.Get(testAuthorizationHeader) == "" {
			w.Header().Set(testChallengeHeader, testNegotiateScheme)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set(testChallengeHeader, testNegotiateToken)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	rt := NewNegotiateAuth(&MockSecurityProvider{}).Transport(server.Client().Transport).(*negotiateRoundTripper)
	defer func() { _ = rt.Close() }()
	req, _ := http.NewRequest("POST", server.URL, strings.NewReader(testSOAPRequest))
	if _, err := rt.RoundTrip(req); err == nil {
		t.Fatal("request with a lost response unexpectedly succeeded")
	}
	if calls := applicationRequests.Load(); calls != 1 {
		t.Fatalf("application requests = %d, want 1", calls)
	}
}

// SSPI's native encryption can consume and overwrite its input.
type inPlaceProvider struct {
	MockSecurityProvider
	wrapped []string
}

func (p *inPlaceProvider) Wrap(data []byte) ([]byte, error) {
	p.wrapped = append(p.wrapped, string(data))
	clear(data)
	return data, nil
}

func TestNegotiateReplacementPreservesOriginalSOAP(t *testing.T) {
	provider := &inPlaceProvider{MockSecurityProvider: MockSecurityProvider{CompleteState: true}}
	var calls int
	base := &MockRoundTripper{RoundTripFunc: func(req *http.Request) (*http.Response, error) {
		defer func() { _ = req.Body.Close() }()
		calls++
		switch calls {
		case 1:
			return nil, errAuthenticationConnectionChanged
		case 2:
			return &http.Response{StatusCode: http.StatusUnauthorized, Body: http.NoBody, Header: http.Header{testChallengeHeader: {testNegotiateScheme}}}, nil
		case 3:
			return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody, Header: http.Header{testChallengeHeader: {testNegotiateToken}}}, nil
		default:
			data, ct := wrapWinRMMultipart([]byte("<reply/>"), 8, winrmProtocol)
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(string(data))), Header: http.Header{testContentTypeHeader: {ct}}}, nil
		}
	}}
	rt := NewNegotiateAuth(provider).Transport(base).(*negotiateRoundTripper)
	defer func() { _ = rt.Close() }()
	req, err := http.NewRequest(http.MethodPost, "http://example.test", strings.NewReader(testSOAPRequest))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if calls != 4 || len(provider.wrapped) != 2 || provider.wrapped[0] != testSOAPRequest || provider.wrapped[1] != testSOAPRequest {
		t.Fatalf("calls=%d wrapped=%q", calls, provider.wrapped)
	}
}

func TestNegotiateFailedResetPreventsReuse(t *testing.T) {
	provider := &MockSecurityProvider{CompleteState: true, ResetError: errors.New("cannot release old context")}
	calls := 0
	base := &MockRoundTripper{RoundTripFunc: func(req *http.Request) (*http.Response, error) {
		_ = req.Body.Close()
		calls++
		return nil, errAuthenticationConnectionChanged
	}}
	rt := NewNegotiateAuth(provider).Transport(base).(*negotiateRoundTripper)
	defer func() { _ = rt.Close() }()
	for range 2 {
		req, err := http.NewRequest(http.MethodPost, "http://example.test", strings.NewReader(testSOAPRequest))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := rt.RoundTrip(req); err == nil {
			t.Fatal("expected a transport failure")
		}
	}
	if calls != 1 {
		t.Fatalf("retried a credential context after reset failed, attempts=%d", calls)
	}
}
