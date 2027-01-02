package auth

import (
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"

	"github.com/icholy/digest"
)

// DigestAuth authenticates WSMan requests with HTTP Digest.
type DigestAuth struct {
	creds Credentials

	// UnencryptedEndpoint permits Digest over direct HTTP to this exact URL.
	// Digest alone does not protect SOAP data or verify the server.
	UnencryptedEndpoint string
}

// NewDigestAuth requires verified HTTPS by default.
func NewDigestAuth(creds Credentials) *DigestAuth {
	return &DigestAuth{creds: creds}
}

// Name returns the HTTP authentication scheme.
func (*DigestAuth) Name() string { return "Digest" }

// Transport uses a bodyless challenge request before sending the first envelope.
func (a *DigestAuth) Transport(base http.RoundTripper) http.RoundTripper {
	return &digestTransport{base: passwordBase(base), auth: *a}
}

type digestTransport struct {
	base http.RoundTripper
	auth DigestAuth

	// The command and pool connections have independent nonce counters.
	mu        sync.Mutex
	endpoint  string
	challenge *digest.Challenge
	count     int
}

func (t *digestTransport) CloseIdleConnections() { closeIdleConnections(t.base) }

func (t *digestTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if err := checkPasswordRequest(req, t.base, t.auth.UnencryptedEndpoint); err != nil {
		return nil, err
	}
	endpoint := req.URL.String()
	chal, count := t.next(endpoint, nil)
	if chal == nil {
		resp, err := t.base.RoundTrip(requestWithBody(req, nil))
		if err != nil {
			return nil, rejectPasswordRequest(req, err)
		}
		chal = digestChallenge(resp)
		drainAuthResponse(resp)
		if chal == nil {
			return nil, rejectPasswordRequest(req, errors.New("server did not offer a supported Digest challenge"))
		}
		chal, count = t.next(endpoint, chal)
	}
	resp, err := t.send(req, chal, count)
	if err != nil || resp.StatusCode != http.StatusUnauthorized {
		return resp, err
	}
	// Only a stale nonce permits retrying an authenticated SOAP operation.
	fresh := digestChallenge(resp)
	t.forget(chal)
	if req.GetBody == nil || !staleDigest(chal, fresh) {
		return resp, nil
	}
	drainAuthResponse(resp)
	retry := req.Clone(req.Context())
	retry.Body, err = req.GetBody()
	if err != nil {
		return nil, err
	}
	chal, count = t.next(endpoint, fresh)
	resp, err = t.send(retry, chal, count)
	if err == nil && resp.StatusCode == http.StatusUnauthorized {
		t.forget(chal)
	}
	return resp, err
}

func staleDigest(old, fresh *digest.Challenge) bool {
	return fresh != nil && fresh.Stale && fresh.Nonce != old.Nonce && fresh.Realm == old.Realm &&
		strings.EqualFold(fresh.Algorithm, old.Algorithm) && old.Userhash == fresh.Userhash &&
		slices.Equal(old.QOP, fresh.QOP)
}

func digestChallenge(resp *http.Response) *digest.Challenge {
	if resp.StatusCode != http.StatusUnauthorized {
		return nil
	}
	c, err := digest.FindChallenge(resp.Header)
	if err != nil || c.Nonce == "" || c.Realm == "" {
		return nil
	}
	return c
}

// Reserve a unique nonce count, including concurrent first requests that
// received the same challenge. Do not hold the lock across network I/O.
func (t *digestTransport) next(endpoint string, fresh *digest.Challenge) (*digest.Challenge, int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if fresh != nil {
		if t.challenge == nil || endpoint != t.endpoint || fresh.Nonce != t.challenge.Nonce || fresh.Realm != t.challenge.Realm {
			t.count = 0
		}
		t.endpoint, t.challenge = endpoint, fresh
	}
	if endpoint != t.endpoint || t.challenge == nil {
		return nil, 0
	}
	t.count++
	return t.challenge, t.count
}

func (t *digestTransport) forget(chal *digest.Challenge) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.challenge == chal {
		t.challenge = nil
	}
}

func (t *digestTransport) send(req *http.Request, chal *digest.Challenge, count int) (*http.Response, error) {
	if req.GetBody == nil && req.Body != nil && req.Body != http.NoBody &&
		chal.SupportsQOP("auth-int") && !chal.SupportsQOP("auth") {
		return nil, rejectPasswordRequest(req, errors.New("authentication with auth-int requires a replayable body"))
	}
	credentials, err := digest.Digest(chal, digest.Options{
		Username: t.auth.creds.Username, Password: t.auth.creds.Password,
		Method: req.Method, URI: req.URL.RequestURI(), GetBody: req.GetBody, Count: count,
	})
	if err != nil {
		return nil, rejectPasswordRequest(req, errors.New("cannot prepare Digest authorization"))
	}
	out := req.Clone(req.Context())
	out.Header.Set(headerAuthorization, credentials.String())
	return t.base.RoundTrip(out)
}
