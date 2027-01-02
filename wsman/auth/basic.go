package auth

import (
	"errors"
	"net/http"
)

// BasicAuth implements HTTP Basic authentication.
type BasicAuth struct {
	creds Credentials

	// UnencryptedEndpoint permits Basic over direct HTTP to this exact URL.
	// This exposes the password and SOAP data. Leave empty for verified HTTPS.
	UnencryptedEndpoint string
}

// NewBasicAuth creates a new Basic authentication handler.
func NewBasicAuth(creds Credentials) *BasicAuth {
	return &BasicAuth{creds: creds}
}

// Name returns the authentication scheme name.
func (a *BasicAuth) Name() string {
	return "Basic"
}

// Transport requires a standard *http.Transport and defaults to verified HTTPS.
// Configure proxies and trust roots on it before handing it to this method.
func (a *BasicAuth) Transport(base http.RoundTripper) http.RoundTripper {
	return &basicTransport{base: passwordBase(base), creds: a.creds, httpEndpoint: a.UnencryptedEndpoint}
}

// Clone the standard transport to isolate its connection pool and exclude
// custom protocol handlers that could bypass TLS verification.
func passwordBase(base http.RoundTripper) http.RoundTripper {
	if base == nil {
		base = http.DefaultTransport
	}
	if tr, ok := base.(*http.Transport); ok && tr != nil {
		return tr.Clone()
	}
	return base
}

// basicTransport adds Basic auth header to requests.
type basicTransport struct {
	base         http.RoundTripper
	creds        Credentials
	httpEndpoint string
}

// RoundTrip implements http.RoundTripper.
func (t *basicTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if err := checkPasswordRequest(req, t.base, t.httpEndpoint); err != nil {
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

// Never add credentials back to a redirect after net/http strips them.
// Plain HTTP is opt-in and scoped to a single trusted endpoint without a proxy.
func checkPasswordRequest(req *http.Request, base http.RoundTripper, endpoint string) error {
	if req.Response != nil || req.URL.User != nil || req.URL.Opaque != "" ||
		(req.Host != "" && req.Host != req.URL.Host) {
		return rejectPasswordRequest(req, errors.New("refusing password authentication on redirect or mismatched authority"))
	}
	if endpoint == "" {
		return requireVerifiedTLS(req, base)
	}
	tr, ok := base.(*http.Transport)
	if ok && tr != nil && tr.Proxy == nil && req.URL.Scheme == schemeHTTP && req.URL.String() == endpoint {
		return nil
	}
	return rejectPasswordRequest(req, errors.New("unencrypted authentication requires a direct request to the trusted endpoint"))
}

func rejectPasswordRequest(req *http.Request, err error) error {
	if req.Body != nil {
		_ = req.Body.Close()
	}
	return err
}
