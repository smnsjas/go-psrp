package client

import (
	"errors"
	"net/url"
	"time"

	"github.com/smnsjas/go-psrp/wsman"
)

// Workers must retain the same settings as the original two connections.
func (c *Config) snapshotWSMan(u *url.URL) {
	if c.WSManConfig != nil {
		settings := *c.WSManConfig
		c.WSManConfig = &settings
	}
	if c.TLSRootCAs != nil {
		c.TLSRootCAs = c.TLSRootCAs.Clone()
	}
	c.WSManOptions = c.requestOptions()
	c.UseTLS = u.Scheme == schemeHTTPS
}

func (c Config) clientSettings() wsman.ClientConfig {
	if c.WSManConfig != nil {
		return *c.WSManConfig
	}
	return wsman.DefaultClientConfig()
}

func (c Config) requestOptions() wsman.RequestOptions {
	opts := c.WSManOptions
	if c.WSManConfig != nil {
		opts.NetworkDelay = time.Duration(c.WSManConfig.NetworkDelayMS) * time.Millisecond
	}
	return opts
}

// Check the chosen mechanism before initializing either security context.
// Explicit NTLM uses the Negotiate switch. Automatic Negotiate may use
// Kerberos even over HTTP, so it must also have permission for Kerberos.
func (c Config) authEnabled(a wsman.ClientAuth) bool {
	switch c.AuthType {
	case AuthBasic:
		return a.Basic
	case AuthDigest:
		return a.Digest
	case AuthCertificate:
		return a.Certificate
	case AuthNTLM:
		return a.Negotiate
	case AuthKerberos:
		return a.Kerberos
	case AuthNegotiate:
		return a.Negotiate && a.Kerberos
	default:
		return false
	}
}

// applyEndpointPolicy runs after resolving the URL. Never use a caller's
// display name, SPN or proxy host to make a TrustedHosts decision.
func (c *Config) applyEndpointPolicy(u *url.URL) error {
	if c.UseTLS && !c.InsecureSkipVerify {
		return nil
	}
	if c.EnableCBT || c.AuthType == AuthNTLM || c.AuthType == AuthCertificate {
		return errors.New("verified HTTPS is required for NTLM, certificates and channel binding")
	}
	if c.UseTLS && c.WSManConfig != nil {
		return errors.New("WinRM client policy requires server certificate verification")
	}
	if c.AuthType != AuthBasic && c.AuthType != AuthDigest {
		// Kerberos protects SOAP and authenticates the service on HTTP.
		return nil
	}
	policy := c.clientSettings()
	if c.UseTLS || !policy.AllowUnencrypted || !policy.TrustsHost(u.Hostname()) {
		return errors.New("password authentication requires verified HTTPS or explicit unencrypted HTTP permission for a trusted host")
	}
	const direct = "direct"
	if c.ProxyURL != "" && c.ProxyURL != direct {
		return errors.New("unencrypted authentication requires a direct connection")
	}
	c.ProxyURL = direct
	return nil
}
