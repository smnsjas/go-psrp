package auth

import (
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"strings"

	"github.com/smnsjas/go-psrp/wsman/transport"
)

const (
	schemeHTTP      = "http"
	schemeHTTPS     = "https"
	schemeNTLM      = "NTLM"
	schemeNegotiate = "Negotiate"

	headerAuthorization   = "Authorization"
	headerWWWAuthenticate = "Www-Authenticate"
	headerContentType     = "Content-Type"
)

func requireVerifiedTLS(req *http.Request, base http.RoundTripper) error {
	tr, standard := base.(*http.Transport)
	// An opaque RoundTripper can bypass certificate verification and the
	// connection trace used by NTLM. Only accept an inspectable TLS policy.
	if standard && tr != nil && req.URL.Scheme == schemeHTTPS &&
		tr.DialTLS == nil && tr.DialTLSContext == nil && //nolint:staticcheck // SA1019: reject the legacy TLS bypass as well.
		(tr.TLSClientConfig == nil || !tr.TLSClientConfig.InsecureSkipVerify) {
		return nil
	}
	if req.Body != nil {
		_ = req.Body.Close()
	}
	return errors.New("authentication requires certificate-verified HTTPS")
}

func closeIdleConnections(base http.RoundTripper) {
	if closer, ok := base.(interface{ CloseIdleConnections() }); ok {
		closer.CloseIdleConnections()
	}
}

func connectionAuthTransport(base http.RoundTripper) http.RoundTripper {
	if base == nil {
		base = http.DefaultTransport
	}
	if tr, ok := base.(*http.Transport); ok {
		// The authenticated pool belongs to this identity. Do not multiplex
		// connection-oriented HTTP authentication exchanges.
		tr = tr.Clone()
		protocols := new(http.Protocols)
		protocols.SetHTTP1(true)
		tr.Protocols = protocols
		tr.MaxConnsPerHost = 1
		tr.DisableKeepAlives = false
		return tr
	}
	return base
}

var errAuthenticationConnectionChanged = errors.New("authentication connection changed")

// authRoundTrip prevents connection-bound credentials and bodies from reaching
// a different connection. The HTTP/1 transport calls GotConn before writing.
func authRoundTrip(base http.RoundTripper, req *http.Request, expected net.Conn) (*http.Response, net.Conn, error) {
	return authRoundTripWithPeer(base, req, expected, nil)
}

// A first authentication token following a bare challenge can go on a fresh
// connection, provided it binds to the same TLS peer as the challenge.
func authRoundTripWithPeer(base http.RoundTripper, req *http.Request, expected net.Conn, peer *tls.ConnectionState) (*http.Response, net.Conn, error) {
	pinned := expected
	var changed, usedPinned, peerChanged bool
	trace := &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) {
			switch {
			case changed || peerChanged:
				// Reject any further transport retry after a mismatch.
			case pinned != nil && pinned != info.Conn:
				changed = true
			case peer != nil && !matchesTLSPeer(info.Conn, peer):
				peerChanged = true
			default:
				pinned = info.Conn
				usedPinned = true
				return
			}
			if info.Conn != nil {
				_ = info.Conn.Close()
			}
		},
	}
	resp, err := base.RoundTrip(req.WithContext(httptrace.WithClientTrace(req.Context(), trace)))
	if changed || peerChanged {
		if resp != nil {
			_ = resp.Body.Close()
		}
		if peerChanged {
			return nil, nil, errors.New("authentication TLS peer changed before the first token could be sent")
		}
		if usedPinned {
			// The request might have been written on the old connection.
			// Return an error without triggering automatic authentication replay.
			return nil, nil, errors.New("authentication connection lost during request")
		}
		return nil, nil, errAuthenticationConnectionChanged
	}
	return resp, pinned, err
}

func matchesTLSPeer(conn net.Conn, peer *tls.ConnectionState) bool {
	tlsConn, ok := conn.(interface{ ConnectionState() tls.ConnectionState })
	if !ok || len(peer.PeerCertificates) == 0 {
		return false
	}
	state := tlsConn.ConnectionState()
	return len(state.PeerCertificates) != 0 &&
		state.PeerCertificates[0].Equal(peer.PeerCertificates[0]) &&
		(len(peer.VerifiedChains) == 0 || len(state.VerifiedChains) != 0)
}

func requestBody(req *http.Request) ([]byte, error) {
	if req.Body == nil || req.Body == http.NoBody {
		return nil, nil
	}
	const limit = transport.MaxEnvelopeSize
	data, err := io.ReadAll(io.LimitReader(req.Body, limit+1))
	err = errors.Join(err, req.Body.Close())
	if err != nil {
		return nil, fmt.Errorf("read request body: %w", err)
	}
	if len(data) > limit {
		return nil, errors.New("authentication: request body exceeds size limit")
	}
	return data, nil
}

func requestWithBody(req *http.Request, data []byte) *http.Request {
	out := req.Clone(req.Context())
	out.Header.Del(headerAuthorization)
	out.Body = http.NoBody
	out.GetBody = nil
	out.ContentLength = int64(len(data))
	if len(data) != 0 {
		out.Body = io.NopCloser(bytes.NewReader(data))
	}
	return out
}

func setAuthToken(req *http.Request, scheme string, token []byte) {
	req.Header.Set(headerAuthorization, scheme+" "+base64.StdEncoding.EncodeToString(token))
}

func drainAuthResponse(resp *http.Response) {
	// Small authentication responses must be consumed for HTTP/1 reuse.
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	_ = resp.Body.Close()
}

func authChallenge(header http.Header, schemes ...string) (scheme, token string) {
	for _, scheme := range schemes {
		for _, field := range header.Values(headerWWWAuthenticate) {
			quoted, escaped := false, false
			start := 0
			for i := 0; i <= len(field); i++ {
				if i == len(field) || (field[i] == ',' && !quoted) {
					name, value, _ := strings.Cut(strings.TrimSpace(field[start:i]), " ")
					if strings.EqualFold(name, scheme) {
						return scheme, strings.TrimSpace(value)
					}
					start = i + 1
					continue
				}
				switch {
				case escaped:
					escaped = false
				case field[i] == '\\' && quoted:
					escaped = true
				case field[i] == '"':
					quoted = !quoted
				}
			}
		}
	}
	return "", ""
}
