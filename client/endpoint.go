package client

import (
	"crypto/tls"
	"errors"
	"fmt"
	"math"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/smnsjas/go-psrp/wsman"
	"github.com/smnsjas/go-psrp/wsman/auth"
	"github.com/smnsjas/go-psrp/wsman/transport"
	"github.com/smnsjas/go-psrpcore/pipeline"
)

const (
	schemeHTTP  = "http"
	schemeHTTPS = "https"
)

// Validate checks transport-independent configuration. New also checks the final URL.
func (c *Config) Validate() error {
	if c.Transport != TransportWSMan && c.Transport != TransportHvSocket {
		return errors.New("unknown transport")
	}
	if err := c.validateSessionLimits(); err != nil {
		return err
	}
	if strings.ContainsAny(c.ConfigurationName, "/\\\x00\r\n") || c.ConfigurationName == "." || c.ConfigurationName == parentDirectory {
		return errors.New("invalid PowerShell configuration name")
	}
	if c.Transport == TransportHvSocket {
		id, err := uuid.Parse(c.VMID)
		if err != nil || id == uuid.Nil {
			return errors.New("invalid VM ID")
		}
		if c.Username == "" || c.Password == "" {
			return errors.New("PowerShell Direct requires a username and password")
		}
		return c.HvSocketOptions.Validate()
	}
	return c.validateWSMan()
}

func (c *Config) validateSessionLimits() error {
	if c.PipelineChannelCapacity < 0 || c.PipelineChannelCapacity > pipeline.MaxChannelCapacity {
		return fmt.Errorf("pipeline channel capacity must be between 0 and %d", pipeline.MaxChannelCapacity)
	}
	if c.MaxMessageBytes < 0 || c.MaxOutputBytes < 0 || c.KeepAliveFailureLimit < 0 ||
		min(c.Timeout, c.RunspaceOpenTimeout, c.KeepAliveInterval, c.KeepAliveTimeout, c.PipelineChannelTimeout) < 0 {
		return errors.New("negative session limit or timeout")
	}
	if min(c.MaxRunspaces, c.MaxConcurrentCommands) < 0 || max(c.MaxRunspaces, c.MaxConcurrentCommands) > math.MaxInt32 {
		return errors.New("runspace limit must fit a nonnegative PSRP Int32")
	}
	if c.Retry != nil && c.Retry.Enabled && c.Retry.MaxAttempts < 1 {
		return errors.New("command retry requires at least one attempt")
	}
	if c.Reconnect.Enabled && c.Reconnect.MaxAttempts < 0 {
		return errors.New("negative reconnection limit")
	}
	return nil
}

func (c *Config) validateWSMan() error {
	if c.WSManConfig != nil {
		if err := c.WSManConfig.Validate(); err != nil {
			return err
		}
		if !c.authEnabled(c.WSManConfig.Auth) {
			return errors.New("selected authentication is disabled by WinRM client policy")
		}
	}
	if err := c.requestOptions().Validate(); err != nil {
		return err
	}
	if c.ResourceURI != "" {
		u, err := url.Parse(c.ResourceURI)
		if err != nil || !isAbsoluteHTTPURL(u) {
			return errors.New("invalid WSMan resource URI")
		}
	}
	if c.Port < 0 || c.Port > 65535 {
		return errors.New("invalid WinRM port")
	}
	if err := transport.ValidateProxyURL(c.ProxyURL); err != nil {
		return err
	}
	return c.validateCredentials()
}

func (c *Config) validateCredentials() error {
	switch c.AuthType {
	case AuthBasic, AuthNTLM, AuthDigest:
		if c.Username == "" || c.Password == "" {
			return errors.New("credentials are required for Basic, Digest and NTLM")
		}
	case AuthCertificate:
		if c.ClientCertificate == nil {
			return errors.New("a TLS client certificate is required")
		}
	case AuthKerberos, AuthNegotiate:
		if c.Username == "" {
			if !auth.SupportsSSO() || c.Password != "" {
				return errors.New("username is required")
			}
		} else if c.Password == "" && c.CCachePath == "" && c.KeytabPath == "" {
			return errors.New("password, credential cache or keytab is required")
		}
	default:
		return errors.New("unknown authentication type")
	}
	return nil
}

func isAbsoluteHTTPURL(u *url.URL) bool {
	return (u.Scheme == schemeHTTP || u.Scheme == schemeHTTPS) && u.Hostname() != "" && u.User == nil && u.Fragment == ""
}

func parseEndpointURL(target string, useTLS bool) (*url.URL, error) {
	if target == "" || strings.TrimSpace(target) != target {
		return nil, errors.New("missing or invalid WinRM host")
	}
	if !strings.Contains(target, "://") {
		if net.ParseIP(target) != nil && strings.Contains(target, ":") {
			target = "[" + target + "]"
		}
		if strings.ContainsAny(target, "/?#@\\") {
			return nil, errors.New("expected a host or an absolute WinRM URL")
		}
		scheme := schemeHTTP
		if useTLS {
			scheme = schemeHTTPS
		}
		target = scheme + "://" + target
	}
	u, err := url.Parse(target)
	if err != nil || !isAbsoluteHTTPURL(u) || strings.HasSuffix(u.Host, ":") ||
		u.RawQuery != "" || u.ForceQuery || u.Opaque != "" {
		return nil, errors.New("invalid WinRM endpoint")
	}
	return u, nil
}

func endpointURL(target string, cfg Config) (*url.URL, error) {
	u, err := parseEndpointURL(target, cfg.UseTLS)
	if err != nil {
		return nil, err
	}
	if u.Scheme == schemeHTTP && cfg.UseTLS {
		return nil, errors.New("an HTTP endpoint conflicts with UseTLS")
	}
	settings := cfg.clientSettings()
	if u.Port() == "" {
		port := cfg.Port
		if port == 0 {
			port = int(settings.DefaultPorts.HTTP)
			if u.Scheme == schemeHTTPS {
				port = int(settings.DefaultPorts.HTTPS)
			}
		}
		u.Host = net.JoinHostPort(u.Hostname(), strconv.Itoa(port))
	} else if port, err := strconv.Atoi(u.Port()); err != nil || port < 1 || port > 65535 {
		return nil, errors.New("invalid WinRM URL port")
	}
	if u.Path == "" {
		u.Path = "/" + settings.URLPrefix
	}
	return u, nil
}

func endpointAuth(u *url.URL, cfg Config) (auth.Authenticator, error) {
	creds := auth.Credentials{Username: cfg.Username, Password: cfg.Password, Domain: cfg.Domain}
	switch cfg.AuthType {
	case AuthBasic:
		a := auth.NewBasicAuth(creds)
		if !cfg.UseTLS {
			a.UnencryptedEndpoint = u.String()
		}
		return a, nil
	case AuthDigest:
		a := auth.NewDigestAuth(creds)
		if !cfg.UseTLS {
			a.UnencryptedEndpoint = u.String()
		}
		return a, nil
	case AuthCertificate:
		return auth.NewCertificateAuth(*cfg.ClientCertificate)
	case AuthNTLM:
		return auth.NewNTLMAuth(creds, auth.WithCBT(cfg.EnableCBT)), nil
	}
	spn := cfg.TargetSPN
	if spn == "" {
		spn = "WSMAN/" + u.Hostname()
	}
	canNegotiate := cfg.AuthType == AuthNegotiate && cfg.UseTLS && !cfg.InsecureSkipVerify
	provider, err := auth.NewKerberosProvider(auth.KerberosProviderConfig{
		Negotiate: canNegotiate,
		TargetSPN: spn, Realm: cfg.Realm, Krb5ConfPath: cfg.Krb5ConfPath, KeytabPath: cfg.KeytabPath, CCachePath: cfg.CCachePath, Credentials: &creds, UseSSO: auth.SupportsSSO() && cfg.Username == "",
	})
	if err != nil {
		if canUsePasswordFallback(cfg, err) {
			return auth.NewNTLMAuth(creds, auth.WithCBT(cfg.EnableCBT)), nil
		}
		return nil, fmt.Errorf("create Kerberos provider: %w", err)
	}
	return auth.NewNegotiateAuth(provider), nil
}

func canUsePasswordFallback(cfg Config, err error) bool {
	return cfg.AuthType == AuthNegotiate && cfg.UseTLS && !cfg.InsecureSkipVerify &&
		errors.Is(err, auth.ErrNoKerberosConfig) && cfg.Krb5ConfPath == "" &&
		cfg.Username != "" && cfg.Password != "" && cfg.KeytabPath == "" && cfg.CCachePath == ""
}

// New validates the effective destination before constructing any authentication context.
func New(hostname string, cfg Config) (*Client, error) {
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("invalid config: %w", err)
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = 120 * time.Second
	}
	if cfg.RunspaceOpenTimeout == 0 {
		cfg.RunspaceOpenTimeout = time.Minute
	}
	if cfg.MaxRunspaces == 0 {
		cfg.MaxRunspaces = max(1, cfg.MaxConcurrentCommands)
	}
	if cfg.Retry != nil {
		retry := *cfg.Retry
		cfg.Retry = &retry
	}
	c := &Client{hostname: hostname, config: cfg, semaphore: newPoolSemaphore(cfg.MaxRunspaces, cfg.MaxQueueSize, cfg.Timeout),
		circuitBreaker: NewCircuitBreaker(cfg.CircuitBreaker)}
	if cfg.Transport == TransportHvSocket {
		return c, nil
	}
	u, err := endpointURL(hostname, cfg)
	if err != nil {
		return nil, err
	}
	cfg.snapshotWSMan(u)
	if err := cfg.applyEndpointPolicy(u); err != nil {
		return nil, err
	}
	cfg.Port, _ = strconv.Atoi(u.Port())
	c.endpoint = u.String()
	c.config = cfg
	a, err := endpointAuth(u, cfg)
	if err != nil {
		return nil, err
	}
	// Connection-oriented authentication serializes requests on a connection.
	// Give the shell long poll its own security context with the same policy.
	scheme := a.Name()
	c.wsman, c.transport, err = newWSManClient(c.endpoint, cfg, a)
	if err != nil {
		return nil, err
	}
	readerAuth, err := endpointAuth(u, cfg)
	if err != nil {
		return nil, errors.Join(err, c.wsman.Close())
	}
	c.poolReader, _, err = newWSManClient(c.endpoint, cfg, readerAuth)
	if err != nil {
		return nil, errors.Join(err, c.wsman.Close())
	}
	if readerAuth.Name() != scheme {
		return nil, errors.Join(errors.New("inconsistent WSMan authentication providers"), c.poolReader.Close(), c.wsman.Close())
	}
	c.poolReader.SetSessionID(c.wsman.SessionID())
	return c, nil
}

func newWSManClient(endpoint string, cfg Config, a auth.Authenticator) (*wsman.Client, *transport.HTTPTransport, error) {
	tr := transport.NewHTTPTransport(transport.WithTimeout(cfg.Timeout), transport.WithProxy(cfg.ProxyURL),
		transport.WithTLSConfig(&tls.Config{MinVersion: tls.VersionTLS12, RootCAs: cfg.TLSRootCAs}),
		transport.WithInsecureSkipVerify(cfg.InsecureSkipVerify))
	tr.Client().Transport = a.Transport(tr.Client().Transport)
	wc, err := wsman.NewClientWithOptions(endpoint, tr, cfg.WSManOptions)
	if err != nil {
		return nil, nil, errors.Join(err, tr.Close())
	}
	return wc, tr, nil
}
