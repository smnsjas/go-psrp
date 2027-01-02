package wsman

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

const (
	configNamespace   = "http://schemas.microsoft.com/wbem/wsman/1/config"
	clientAuthElement = "Auth"
	localHosts        = "<local>"

	// ResourceURIClientConfig identifies the WinRM client settings.
	ResourceURIClientConfig = configNamespace + "/client"
	// ResourceURIClientAuth identifies the client authentication settings.
	ResourceURIClientAuth = ResourceURIClientConfig + "/auth"
)

// ClientConfig represents the WinRM client resource (MS-WSMV 2.2.4.6).
// Start with DefaultClientConfig to override individual settings.
type ClientConfig struct {
	NetworkDelayMS   uint32 `xml:"NetworkDelayms"`
	URLPrefix        string
	AllowUnencrypted bool
	Auth             ClientAuth
	DefaultPorts     ClientDefaultPorts
	TrustedHosts     string
}

// ClientAuth lists enabled authentication mechanisms (MS-WSMV 2.2.4.4).
// Enabling a mechanism does not supply an implementation for it.
type ClientAuth struct {
	Basic, Digest, Kerberos, Negotiate, Certificate, CredSSP bool
}

// ClientDefaultPorts sets the fallback ports for each transport (MS-WSMV 2.2.4.5).
type ClientDefaultPorts struct {
	HTTP, HTTPS uint16
}

// DefaultClientConfig returns the protocol defaults without consulting the host.
func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		NetworkDelayMS: 5000,
		URLPrefix:      "wsman",
		Auth: ClientAuth{
			Basic: true, Digest: true, Kerberos: true, Negotiate: true, Certificate: true,
		},
		DefaultPorts: ClientDefaultPorts{HTTP: 5985, HTTPS: 5986},
	}
}

var (
	clientPrefix = regexp.MustCompile(`^[a-zA-Z0-9_/]+$`)
	hostLabel    = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)
	netBIOSLabel = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_-]{0,14}$`)
	numericLabel = regexp.MustCompile(`^([0-9]+|0[xX][0-9a-fA-F]+)$`)
)

// Validate checks the client settings before use or serialization.
func (c ClientConfig) Validate() error {
	switch {
	case c.NetworkDelayMS < 500:
		return errors.New("NetworkDelayms must be at least 500")
	case !clientPrefix.MatchString(c.URLPrefix) || strings.HasPrefix(c.URLPrefix, "/") || strings.HasSuffix(c.URLPrefix, "/"):
		return errors.New("invalid WinRM URLPrefix")
	case c.DefaultPorts.HTTP == 0 || c.DefaultPorts.HTTPS == 0:
		return errors.New("WinRM default ports must be positive")
	case !validTrustedHosts(c.TrustedHosts):
		return errors.New("invalid WinRM TrustedHosts list")
	}
	return nil
}

// TrustsHost matches an endpoint hostname or IP address against TrustedHosts.
// It never resolves names and rejects malformed lists even if one entry matches.
func (c ClientConfig) TrustsHost(host string) bool {
	ip := trustedIP(host)
	if (!ip.IsValid() && !validHostName(host)) || !validTrustedHosts(c.TrustedHosts) {
		return false
	}
	if c.TrustedHosts == "*" {
		return true
	}
	host = strings.ToLower(host)
	for entry := range strings.SplitSeq(c.TrustedHosts, ",") {
		if matchesTrustedHost(entry, host, ip) {
			return true
		}
	}
	return false
}

func matchesTrustedHost(entry, host string, ip netip.Addr) bool {
	if ip.IsValid() {
		return trustedIP(entry) == ip
	}
	if entry == localHosts {
		return netBIOSLabel.MatchString(host)
	}
	pattern := strings.ToLower(entry)
	if suffix, ok := strings.CutPrefix(pattern, "*"); ok {
		return strings.HasSuffix(host, suffix)
	}
	if prefix, ok := strings.CutSuffix(pattern, "*"); ok {
		return strings.HasPrefix(host, prefix)
	}
	return host == pattern
}

func validTrustedHosts(list string) bool {
	if list == "" || list == "*" {
		return true
	}
	for entry := range strings.SplitSeq(list, ",") {
		if entry == localHosts || trustedIP(entry).IsValid() {
			continue
		}
		if entry == "*" {
			return false
		}
		// A single wildcard can replace part of the first or last label.
		if strings.HasPrefix(entry, "*") || strings.HasSuffix(entry, "*") {
			entry = strings.Replace(entry, "*", "x", 1)
		}
		if !validHostName(entry) {
			return false
		}
	}
	return true
}

// WinRM accepts bracketed IPv6 in TrustedHosts. An endpoint hostname typically
// omits the brackets. Keep IP addresses out of DNS wildcard and local matches.
func trustedIP(host string) netip.Addr {
	bracketed := strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]")
	if bracketed {
		host = host[1 : len(host)-1]
	}
	ip, _ := netip.ParseAddr(host)
	if ip.Zone() != "" || bracketed && !ip.Is6() {
		return netip.Addr{}
	}
	return ip
}

func validHostName(host string) bool {
	if strings.Contains(host, "_") {
		return netBIOSLabel.MatchString(host)
	}
	if len(host) > 253 {
		return false
	}
	// Keep malformed or abbreviated numeric addresses out of the name path.
	numeric := true
	for label := range strings.SplitSeq(host, ".") {
		if !hostLabel.MatchString(label) {
			return false
		}
		numeric = numeric && numericLabel.MatchString(label)
	}
	return !numeric
}

// MarshalXML emits a cfg:Client resource.
func (c ClientConfig) MarshalXML(e *xml.Encoder, start xml.StartElement) error {
	if err := c.Validate(); err != nil {
		return err
	}
	type wire ClientConfig
	start.Name = xml.Name{Space: configNamespace, Local: "Client"}
	return e.EncodeElement(wire(c), start)
}

// MarshalXML emits a cfg:Auth resource.
func (a ClientAuth) MarshalXML(e *xml.Encoder, start xml.StartElement) error {
	type wire ClientAuth
	start.Name = xml.Name{Space: configNamespace, Local: clientAuthElement}
	return e.EncodeElement(wire(a), start)
}

// ParseClientConfig reads a single cfg:Client resource. Older WinRM versions
// omit some settings, which retain their protocol defaults.
func ParseClientConfig(data []byte) (ClientConfig, error) {
	c := DefaultClientConfig()
	fields := configFields{
		"NetworkDelayms":   &c.NetworkDelayMS,
		"URLPrefix":        &c.URLPrefix,
		"AllowUnencrypted": &c.AllowUnencrypted,
		clientAuthElement:  authFields(&c.Auth),
		"DefaultPorts":     configFields{"HTTP": &c.DefaultPorts.HTTP, "HTTPS": &c.DefaultPorts.HTTPS},
		"TrustedHosts":     &c.TrustedHosts,
		"spn_prefix":       new(string), // Native WinRM extension outside ClientType.
	}
	if err := parseClientResource(data, "Client", ResourceURIClientConfig, fields); err != nil {
		return ClientConfig{}, err
	}
	if strings.TrimSpace(c.TrustedHosts) == "" {
		c.TrustedHosts = ""
	}
	if err := c.Validate(); err != nil {
		return ClientConfig{}, err
	}
	return c, nil
}

// ParseClientAuth reads a single cfg:Auth resource with client defaults.
func ParseClientAuth(data []byte) (ClientAuth, error) {
	a := DefaultClientConfig().Auth
	if err := parseClientResource(data, clientAuthElement, ResourceURIClientAuth, authFields(&a)); err != nil {
		return ClientAuth{}, err
	}
	return a, nil
}

// ApplyResource replaces the client settings or just the authentication policy.
// On error the existing configuration is unchanged.
func (c *ClientConfig) ApplyResource(resourceURI string, data []byte) error {
	next := *c
	var err error
	switch resourceURI {
	case ResourceURIClientConfig:
		next, err = ParseClientConfig(data)
	case ResourceURIClientAuth:
		next.Auth, err = ParseClientAuth(data)
		if err == nil {
			err = next.Validate()
		}
	default:
		return errors.New("unknown WinRM client resource URI")
	}
	if err != nil {
		return err
	}
	*c = next
	return nil
}

func authFields(a *ClientAuth) configFields {
	return configFields{
		"Basic": &a.Basic, "Digest": &a.Digest, "Kerberos": &a.Kerberos,
		"Negotiate": &a.Negotiate, "Certificate": &a.Certificate, "CredSSP": &a.CredSSP,
	}
}

// Each field is consumed once. Unknown names, namespace changes and duplicate
// policy settings must not silently change which authentication is permitted.
type configFields map[string]any

// encoding/xml resolves prefixes but permits duplicate namespace declarations.
func uniqueConfigAttrs(e xml.StartElement) bool {
	seen := make(map[xml.Name]bool, len(e.Attr))
	for _, attr := range e.Attr {
		if seen[attr.Name] {
			return false
		}
		seen[attr.Name] = true
	}
	return true
}

func parseClientResource(data []byte, root, uri string, fields configFields) error {
	d, err := responseDecoder(bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf}))
	if err != nil {
		return err
	}
	for {
		token, err := d.Token()
		if err != nil {
			return fmt.Errorf("read WSMan %s resource: %w", root, err)
		}
		switch t := token.(type) {
		case xml.StartElement:
			// WinRM uses the resource URI. The protocol examples use the
			// shared config namespace. Descendants must follow their root.
			ns := t.Name.Space
			if t.Name.Local != root || (ns != configNamespace && ns != uri) || !uniqueConfigAttrs(t) {
				return fmt.Errorf("expected WSMan %s resource", root)
			}
			if err := fields.decode(d, ns); err != nil {
				return err
			}
			return checkEnvelopeEnd(d)
		case xml.Comment, xml.ProcInst:
			continue
		case xml.CharData:
			if len(bytes.TrimSpace(t)) != 0 {
				return errors.New("unexpected text before WSMan resource")
			}
		default:
			return errors.New("unexpected directive before WSMan resource")
		}
	}
}

func (fields configFields) decode(d *xml.Decoder, ns string) error {
	for {
		token, err := d.Token()
		if err != nil {
			return err
		}
		switch t := token.(type) {
		case xml.EndElement:
			return nil
		case xml.StartElement:
			dest, ok := fields[t.Name.Local]
			if !ok || t.Name.Space != ns || !uniqueConfigAttrs(t) {
				return fmt.Errorf("unknown or duplicate WinRM setting %q", t.Name.Local)
			}
			delete(fields, t.Name.Local)
			if err := decodeConfigField(d, t, dest); err != nil {
				return fmt.Errorf("WinRM %s: %w", t.Name.Local, err)
			}
		case xml.Comment:
			continue
		case xml.CharData:
			if len(bytes.TrimSpace(t)) != 0 {
				return errors.New("unexpected text in WSMan resource")
			}
		default:
			return errors.New("unexpected XML in WSMan resource")
		}
	}
}

func decodeConfigField(d *xml.Decoder, start xml.StartElement, dest any) error {
	if children, ok := dest.(configFields); ok {
		return children.decode(d, start.Name.Space)
	}
	var v struct {
		Text     string     `xml:",chardata"`
		Children []struct{} `xml:",any"`
	}
	if err := d.DecodeElement(&v, &start); err != nil {
		return err
	}
	if len(v.Children) != 0 {
		return errors.New("expected a scalar setting")
	}
	text := strings.Trim(v.Text, " \t\r\n")
	switch p := dest.(type) {
	case *string:
		*p = v.Text
	case *bool:
		var err error
		*p, err = parseXMLBool(v.Text)
		return err
	case *uint32:
		n, err := strconv.ParseUint(text, 10, 32)
		if err != nil {
			return err
		}
		*p = uint32(n)
	case *uint16:
		n, err := strconv.ParseUint(text, 10, 16)
		if err != nil {
			return err
		}
		*p = uint16(n)
	}
	return nil
}
