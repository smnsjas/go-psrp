package auth

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/icholy/digest"
)

const digestOffer = `Digest realm="wsman",nonce="first",qop="auth",algorithm=SHA-256`

func TestDigestAuthentication(t *testing.T) {
	var count atomic.Int32
	creds := Credentials{Username: transportUsername, Password: transportPassword}
	chal, err := digest.ParseChallenge(digestOffer)
	if err != nil {
		t.Fatal(err)
	}
	const soap = "<Envelope/>"
	const uri = "/winrm/soap?test=1"
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		n := int(count.Add(1)) - 1
		h := r.Header.Get(headerAuthorization)
		if n == 0 {
			if h != "" || len(body) != 0 {
				t.Error("sent data before challenge")
			}
			w.Header().Add(headerWWWAuthenticate, `Basic realm="ignored"`)
			w.Header().Add(headerWWWAuthenticate, digestOffer)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		got, err := digest.ParseCredentials(h)
		if err != nil || got.Nc != n || got.URI != uri || string(body) != soap {
			t.Error("invalid Digest request or count")
			return
		}
		want, err := digest.Digest(chal, digest.Options{Username: creds.Username, Password: creds.Password, Method: http.MethodPost, URI: uri, Count: n, Cnonce: got.Cnonce})
		if err != nil || got.Response != want.Response {
			t.Error("invalid challenge response")
		}
	}))
	defer server.Close()
	client := server.Client()
	client.Transport = NewDigestAuth(creds).Transport(client.Transport)
	defer client.CloseIdleConnections()
	for range 2 {
		resp, err := client.Post(server.URL+uri, "application/soap+xml", strings.NewReader(soap))
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
	}
	if count.Load() != 3 {
		t.Fatal("expected one challenge and two envelopes")
	}
}

func TestDigestChallengeRetry(t *testing.T) {
	const fresh = `Digest realm="wsman",nonce="second",qop="auth",algorithm=SHA-256,stale=true`
	for _, tt := range []struct {
		name, challenge string
		attempts        int32
	}{
		{"stale", fresh, 2},
		{"same nonce", digestOffer + ",stale=true", 1},
		{"rejected", digestOffer, 1},
		{"changed realm", strings.Replace(fresh, "wsman", "other", 1), 1},
		{"changed algorithm", strings.Replace(fresh, "SHA-256", "MD5", 1), 1},
		{"changed protection", strings.Replace(fresh, `qop="auth",`, "", 1), 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var probes, attempts atomic.Int32
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				h := r.Header.Get(headerAuthorization)
				if h == "" {
					probes.Add(1)
					w.Header().Set(headerWWWAuthenticate, digestOffer)
				} else {
					attempts.Add(1)
					w.Header().Set(headerWWWAuthenticate, tt.challenge)
				}
				w.WriteHeader(http.StatusUnauthorized)
			}))
			defer srv.Close()
			c := srv.Client()
			c.Transport = NewDigestAuth(Credentials{Username: transportUsername, Password: transportPassword}).Transport(c.Transport)
			defer c.CloseIdleConnections()
			for range 2 {
				resp, err := c.Post(srv.URL, "text/plain", strings.NewReader("soap"))
				if err != nil {
					t.Fatal(err)
				}
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusUnauthorized {
					t.Fatal("lost 401")
				}
			}
			if attempts.Load() != 2*tt.attempts || probes.Load() != 2 {
				t.Fatalf("attempts=%d probes=%d", attempts.Load(), probes.Load())
			}
		})
	}
}

func TestDigestRequiresChallenge(t *testing.T) {
	for _, offer := range []string{"", `Basic realm="other"`, `Digest realm="wsman"`, `Digest realm="wsman",nonce="first",qop="auth-int"`} {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get(headerAuthorization) != "" || r.ContentLength != 0 {
				t.Error("unexpected credential or data")
			}
			if offer != "" {
				w.Header().Set(headerWWWAuthenticate, offer)
				w.WriteHeader(http.StatusUnauthorized)
			}
		}))
		c := srv.Client()
		c.Transport = NewDigestAuth(Credentials{}).Transport(c.Transport)
		resp, err := c.Post(srv.URL, "text/plain", io.NopCloser(strings.NewReader("soap")))
		if err == nil {
			_ = resp.Body.Close()
			t.Error("accepted invalid challenge or non-replayable body")
		}
		c.CloseIdleConnections()
		srv.Close()
	}
}

func TestPasswordTransportRedirect(t *testing.T) {
	dst := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("followed redirect")
	}))
	defer dst.Close()
	src := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(headerAuthorization) == "" {
			w.Header().Set(headerWWWAuthenticate, digestOffer)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		http.Redirect(w, r, dst.URL, http.StatusTemporaryRedirect)
	}))
	defer src.Close()
	for _, provider := range []Authenticator{NewBasicAuth(Credentials{}), NewDigestAuth(Credentials{})} {
		c := &http.Client{Transport: provider.Transport(src.Client().Transport)}
		resp, err := c.Post(src.URL, "text/plain", strings.NewReader("body"))
		if err == nil {
			_ = resp.Body.Close()
			t.Errorf("%s allowed redirect", provider.Name())
		}
		c.CloseIdleConnections()
	}
}
