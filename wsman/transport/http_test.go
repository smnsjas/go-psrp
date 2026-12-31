package transport

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestHTTPTransport_WithTimeout(t *testing.T) {
	const timeout = 30 * time.Second
	tr := NewHTTPTransport(WithTimeout(timeout))
	if tr.Client().Timeout != timeout {
		t.Errorf("got timeout %v, want %v", tr.Client().Timeout, timeout)
	}
}

func TestHTTPTransport_WithTLSConfig(t *testing.T) {
	cfg := new(tls.Config)
	option := WithTLSConfig(cfg)
	first := NewHTTPTransport(option)
	second := NewHTTPTransport(option, WithInsecureSkipVerify(true))

	secure := first.Client().Transport.(*http.Transport).TLSClientConfig
	testOnly := second.Client().Transport.(*http.Transport).TLSClientConfig
	if cfg.MinVersion != 0 || cfg.InsecureSkipVerify {
		t.Error("caller-owned TLS settings changed")
	}
	if secure.MinVersion != tls.VersionTLS12 || secure.InsecureSkipVerify || !testOnly.InsecureSkipVerify {
		t.Error("transports should enforce the TLS floor and isolate verification settings")
	}
}

func TestHTTPTransportNilTLSConfig(t *testing.T) {
	tr := NewHTTPTransport(WithTLSConfig(nil))
	cfg := tr.Client().Transport.(*http.Transport).TLSClientConfig
	if cfg == nil || cfg.MinVersion != tls.VersionTLS12 || cfg.InsecureSkipVerify {
		t.Error("expected verified TLS defaults")
	}
}

func TestHTTPTransportPost(t *testing.T) {
	const request = "<request>λ</request>"
	const response = "<response>ok</response>"
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Proto != "HTTP/1.1" || r.TLS.Version != tls.VersionTLS13 {
			t.Errorf("unexpected request %s %s over TLS %x", r.Method, r.Proto, r.TLS.Version)
		}
		if r.ContentLength != int64(len(request)) || len(r.TransferEncoding) != 0 {
			t.Errorf("length %d, transfer encoding %v", r.ContentLength, r.TransferEncoding)
		}
		if ct := r.Header.Get("Content-Type"); ct != "application/soap+xml;charset=UTF-8" {
			t.Errorf("unexpected Content-Type: %s", ct)
		}
		if body, err := io.ReadAll(r.Body); err != nil || string(body) != request {
			t.Errorf("request body = %q, %v", body, err)
		}
		_, _ = io.WriteString(w, response)
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()

	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	const http2 = "h2"
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, NextProtos: []string{http2, "http/1.1"}}
	tr := NewHTTPTransport(WithTLSConfig(cfg))
	defer tr.CloseIdleConnections()
	if tr.Client().Transport.(*http.Transport).TLSClientConfig.MinVersion != tls.VersionTLS13 {
		t.Fatal("lowered the caller's TLS minimum")
	}
	body, err := tr.Post(t.Context(), server.URL, []byte(request))
	if err != nil || string(body) != response {
		t.Fatalf("response = %q, %v", body, err)
	}
	if cfg.NextProtos[0] != http2 {
		t.Error("caller protocol preference changed")
	}
}

func TestHTTPTransportCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		cancel()
		<-r.Context().Done()
	}))
	defer server.Close()

	_, err := NewHTTPTransport().Post(ctx, server.URL, nil)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Post returned %v, want cancellation", err)
	}
}

func TestHTTPTransportStatus(t *testing.T) {
	const fault = "<Fault>private details</Fault>"
	for _, code := range []int{400, 401, 403, 500} {
		t.Run(http.StatusText(code), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(code)
				_, _ = io.WriteString(w, fault)
			}))
			defer server.Close()

			body, err := NewHTTPTransport().Post(t.Context(), server.URL, nil)
			var status *HTTPStatusError
			if !errors.As(err, &status) || status.StatusCode != code || strings.Contains(err.Error(), "private") {
				t.Fatalf("unexpected status error %v", err)
			}
			if errors.Is(err, ErrUnauthorized) != (code == http.StatusUnauthorized) {
				t.Errorf("unexpected unauthorized classification for %d", code)
			}
			want := fault
			if code == http.StatusUnauthorized || code == http.StatusForbidden {
				want = ""
			}
			if string(body) != want {
				t.Errorf("body = %q, want %q", body, want)
			}
		})
	}
}

func TestHTTPTransportClose(t *testing.T) {
	tr := NewHTTPTransport()
	tr.StopRequests()
	if _, err := tr.Post(t.Context(), "", nil); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Post after StopRequests returned %v", err)
	}
	for range 2 {
		if err := tr.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

// TestHTTPTransport_WithProxy verifies proxy configuration.
func TestHTTPTransport_WithProxy(t *testing.T) {
	tests := []struct {
		name     string
		proxyURL string
		wantNil  bool
	}{
		{"empty uses defaults", "", false},
		{"direct bypasses proxy", "direct", true},
		{"explicit proxy URL", "http://proxy.example.com:8080", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tr := NewHTTPTransport(WithProxy(tt.proxyURL))

			httpTransport, ok := tr.client.Transport.(*http.Transport)
			if !ok {
				t.Fatal("transport is not *http.Transport")
			}

			if (httpTransport.Proxy == nil) != tt.wantNil {
				t.Fatalf("Proxy is nil = %t, want %t", httpTransport.Proxy == nil, tt.wantNil)
			}
		})
	}
}

func TestHTTPTransportInvalidProxy(t *testing.T) {
	if err := ValidateProxyURL("http://proxy.example.com:"); err == nil {
		t.Error("accepted a proxy with an empty port")
	}
	const badProxy = "socks5://proxy-user:secret@proxy.example.com"
	if err := ValidateProxyURL(badProxy); err == nil || strings.Contains(err.Error(), "secret") {
		t.Fatalf("invalid proxy validation error = %v", err)
	}
	tr := NewHTTPTransport(WithProxy(badProxy))
	if _, err := tr.Post(context.Background(), "https://example.test", nil); err == nil ||
		strings.Contains(err.Error(), "secret") {
		t.Fatalf("invalid proxy request error = %v", err)
	}
}

func TestHTTPTransportRefusesRedirect(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("WSMan client followed a redirect")
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	}))
	defer origin.Close()
	tr := NewHTTPTransport()
	_, err := tr.Post(context.Background(), origin.URL, []byte("<request/>"))
	var status *HTTPStatusError
	if !errors.As(err, &status) || status.StatusCode != http.StatusTemporaryRedirect {
		t.Fatalf("redirect error = %v", err)
	}
}

func TestReadResponseBodyLimit(t *testing.T) {
	const size = 1024
	for _, tt := range []struct {
		name          string
		length, limit int64
		size          int
		wantErr       error
	}{
		{"exact", size, size, size, nil},
		{"unknown", -1, size, size, nil},
		{"unknown over", -1, size, size + 1, ErrResponseTooLarge},
		{"declared over", size + 1, size, size + 1, ErrResponseTooLarge},
		{"underreported", size, size, size + 1, ErrResponseTooLarge},
		{"maximum limit", size, math.MaxInt64, size, nil},
		{"empty", 0, 0, 0, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			reply := strings.Repeat("a", tt.size)
			body := strings.NewReader(reply)
			resp := &http.Response{Body: io.NopCloser(body), ContentLength: tt.length}
			data, err := ReadResponseBody(resp, tt.limit)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("got %v, want %v", err, tt.wantErr)
			}
			if err != nil && data != nil {
				t.Fatal("returned partial data after a read error")
			}
			if err == nil && string(data) != reply {
				t.Fatalf("read %d bytes, want %d", len(data), tt.size)
			}
			if tt.length > tt.limit && body.Len() != tt.size {
				t.Fatal("read a response with oversized Content-Length")
			}
		})
	}
}

func TestHTTPTransportTruncatedResponse(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "1024")
		_, _ = io.WriteString(w, "short")
	}))
	defer server.Close()
	data, err := NewHTTPTransport().Post(t.Context(), server.URL, nil)
	if !errors.Is(err, io.ErrUnexpectedEOF) || data != nil {
		t.Fatalf("truncated response = %q, %v", data, err)
	}
}

func BenchmarkReadResponseBody(b *testing.B) {
	for _, size := range []int{1024, 64 << 10, 512000} {
		data := make([]byte, size)
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			var r bytes.Reader
			resp := &http.Response{Body: io.NopCloser(&r), ContentLength: int64(size)}
			b.SetBytes(int64(size))
			b.ReportAllocs()
			for b.Loop() {
				r.Reset(data)
				body, err := ReadResponseBody(resp, MaxEnvelopeSize)
				if err != nil || len(body) != size {
					b.Fatalf("got %d bytes, %v", len(body), err)
				}
			}
		})
	}
}
