package auth

import (
	"net/http"
)

// BasicAuth implements HTTP Basic authentication.
type BasicAuth struct {
	creds Credentials
}

// NewBasicAuth creates a new Basic authentication handler.
func NewBasicAuth(creds Credentials) *BasicAuth {
	return &BasicAuth{creds: creds}
}

// Name returns the authentication scheme name.
func (a *BasicAuth) Name() string {
	return "Basic"
}

// Transport requires a standard *http.Transport with verified HTTPS.
// Configure proxies and trust roots on it before handing it to this method.
func (a *BasicAuth) Transport(base http.RoundTripper) http.RoundTripper {
	if base == nil {
		base = http.DefaultTransport
	}
	return &basicTransport{
		base:  base,
		creds: a.creds,
	}
}

// basicTransport adds Basic auth header to requests.
type basicTransport struct {
	base  http.RoundTripper
	creds Credentials
}

// RoundTrip implements http.RoundTripper.
func (t *basicTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if err := requireVerifiedTLS(req, t.base); err != nil {
		return nil, err
	}

	// Clone the request to avoid mutating the original
	reqCopy := req.Clone(req.Context())

	reqCopy.SetBasicAuth(t.creds.Username, t.creds.Password)

	return t.base.RoundTrip(reqCopy)
}

func (t *basicTransport) CloseIdleConnections() {
	closeIdleConnections(t.base)
}
