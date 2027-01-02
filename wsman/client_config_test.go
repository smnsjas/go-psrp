package wsman

import (
	"encoding/xml"
	"math"
	"strings"
	"testing"
)

const (
	cfgXMLNS    = "http://schemas.microsoft.com/wbem/wsman/1/config"
	clientStart = `<Client xmlns="` + cfgXMLNS + `">`
	authStart   = `<Auth xmlns="` + cfgXMLNS + `">`
)

func TestClientConfigDefaults(t *testing.T) {
	if ResourceURIClientConfig != cfgXMLNS+"/client" || ResourceURIClientAuth != cfgXMLNS+"/client/auth" {
		t.Fatal("unexpected client resource URIs")
	}
	want := ClientConfig{
		NetworkDelayMS: 5000,
		URLPrefix:      "wsman",
		Auth:           ClientAuth{Basic: true, Digest: true, Kerberos: true, Negotiate: true, Certificate: true},
		DefaultPorts:   ClientDefaultPorts{HTTP: 5985, HTTPS: 5986},
	}
	if cfg := DefaultClientConfig(); cfg != want || cfg.Validate() != nil {
		t.Fatalf("invalid defaults: %+v", cfg)
	}
	cfg, err := ParseClientConfig([]byte(clientStart + `<Auth/><TrustedHosts> </TrustedHosts></Client>`))
	if err != nil || cfg != want {
		t.Fatalf("omitted settings = %+v, %v", cfg, err)
	}
}

func TestClientConfigResource(t *testing.T) {
	// A legacy WinRM configuration can omit Certificate and CredSSP.
	const data = `<cfg:Client xmlns:cfg="` + cfgXMLNS + `">
		<cfg:NetworkDelayms>500</cfg:NetworkDelayms>
		<cfg:URLPrefix>Mgmt_1/WinRM</cfg:URLPrefix>
		<cfg:AllowUnencrypted>1</cfg:AllowUnencrypted>
		<cfg:Auth>
			<cfg:Basic Source="GPO">false</cfg:Basic><cfg:Digest>0</cfg:Digest>
			<cfg:Kerberos>true</cfg:Kerberos><cfg:Negotiate>false</cfg:Negotiate>
		</cfg:Auth>
		<cfg:DefaultPorts><cfg:HTTP>80</cfg:HTTP><cfg:HTTPS>443</cfg:HTTPS></cfg:DefaultPorts>
		<cfg:TrustedHosts>&lt;local&gt;,*.example.org</cfg:TrustedHosts>
		<cfg:spn_prefix>HTTP</cfg:spn_prefix>
	</cfg:Client>`
	cfg, err := ParseClientConfig([]byte(data))
	want := ClientConfig{
		NetworkDelayMS: 500, URLPrefix: "Mgmt_1/WinRM", AllowUnencrypted: true,
		Auth:         ClientAuth{Kerberos: true, Certificate: true},
		DefaultPorts: ClientDefaultPorts{HTTP: 80, HTTPS: 443},
		TrustedHosts: "<local>,*.example.org",
	}
	if err != nil || cfg != want {
		t.Fatalf("client resource = %+v, %v", cfg, err)
	}

	cfg.NetworkDelayMS = math.MaxUint32
	cfg.DefaultPorts = ClientDefaultPorts{HTTP: 1, HTTPS: math.MaxUint16}
	wire, err := xml.Marshal(cfg)
	if err != nil || !strings.HasPrefix(string(wire), clientStart) ||
		!strings.Contains(string(wire), "<NetworkDelayms>4294967295</NetworkDelayms>") ||
		!strings.Contains(string(wire), "&lt;local&gt;") {
		t.Fatalf("client XML = %s, %v", wire, err)
	}
	if got, err := ParseClientConfig(wire); err != nil || got != cfg {
		t.Fatalf("client round trip = %+v, %v", got, err)
	}
}

func TestClientAuthResource(t *testing.T) {
	a, err := ParseClientAuth([]byte(authStart + `<Digest>0</Digest><CredSSP>true</CredSSP></Auth>`))
	want := DefaultClientConfig().Auth
	want.Digest, want.CredSSP = false, true
	if err != nil || a != want {
		t.Fatalf("auth resource = %+v, %v", a, err)
	}
	for _, policy := range []ClientAuth{a, {}} {
		wire, err := xml.Marshal(policy)
		if err != nil || !strings.HasPrefix(string(wire), authStart) {
			t.Fatalf("auth XML = %s, %v", wire, err)
		}
		if got, err := ParseClientAuth(wire); err != nil || got != policy {
			t.Fatalf("auth round trip = %+v, %v", got, err)
		}
	}
}

func TestClientConfigApplyResource(t *testing.T) {
	const clientXML = `<Client xmlns="` + cfgXMLNS + `/client">
		<NetworkDelayms>750</NetworkDelayms><URLPrefix>custom</URLPrefix>
		<Auth><Basic>false</Basic><Negotiate>false</Negotiate></Auth>
		<DefaultPorts><HTTPS>443</HTTPS></DefaultPorts><TrustedHosts>node</TrustedHosts>
	</Client>`
	const authXML = `<Auth xmlns="` + cfgXMLNS + `/client/auth">
		<Basic>true</Basic><Kerberos>0</Kerberos><Certificate>false</Certificate>
	</Auth>`
	var cfg ClientConfig
	if err := cfg.ApplyResource(ResourceURIClientConfig, []byte(clientXML)); err != nil {
		t.Fatal(err)
	}
	want := DefaultClientConfig()
	want.NetworkDelayMS, want.URLPrefix, want.TrustedHosts = 750, "custom", "node"
	want.Auth.Basic, want.Auth.Negotiate, want.DefaultPorts.HTTPS = false, false, 443
	if cfg != want {
		t.Fatalf("native client = %+v, want %+v", cfg, want)
	}
	if err := cfg.ApplyResource(ResourceURIClientAuth, []byte(authXML)); err != nil {
		t.Fatal(err)
	}
	want.Auth = ClientAuth{Basic: true, Digest: true, Negotiate: true}
	if cfg != want {
		t.Fatalf("auth update = %+v, want %+v", cfg, want)
	}
	for _, tc := range []struct{ uri, data string }{
		{ResourceURIClientConfig, authXML},
		{ResourceURIClientAuth, clientXML},
		{strings.ToUpper(ResourceURIClientAuth), authXML},
		{ResourceURIClientAuth, authStart + "<Basic>false</Basic><Digest>bad</Digest></Auth>"},
		{ResourceURIClientConfig, clientStart + "<URLPrefix>invalid/</URLPrefix></Client>"},
		{ResourceURIClientAuth, `<Auth xmlns="` + ResourceURIClientConfig + `"/>`},
		{ResourceURIClientConfig, `<Client xmlns="` + ResourceURIClientAuth + `"/>`},
		{ResourceURIClientConfig, clientStart + `<Auth xmlns="` + ResourceURIClientAuth + `"/></Client>`},
		{ResourceURIClientConfig, strings.Replace(clientXML, "<Auth>", authStart, 1)},
	} {
		if err := cfg.ApplyResource(tc.uri, []byte(tc.data)); err == nil || cfg != want {
			t.Errorf("invalid update %q to %q yielded %+v, %v", tc.data, tc.uri, cfg, err)
		}
	}
}

func TestClientConfigRejectInvalidResource(t *testing.T) {
	for _, body := range []string{
		`<NetworkDelayms>499</NetworkDelayms>`, `<NetworkDelayms>4294967296</NetworkDelayms>`,
		`<URLPrefix/>`, `<URLPrefix>/wsman</URLPrefix>`, `<URLPrefix>a/</URLPrefix>`,
		`<URLPrefix>../x</URLPrefix>`, `<URLPrefix>a?b</URLPrefix>`,
		`<AllowUnencrypted>True</AllowUnencrypted>`,
		`<Auth/><Auth/>`, `<Auth><Basic>0</Basic><Basic>1</Basic></Auth>`,
		`<Auth xmlns="other" xmlns="` + cfgXMLNS + `"/>`,
		`<Auth xmlns:x="` + cfgXMLNS + `"><Basic>0</Basic><x:Basic>1</x:Basic></Auth>`,
		`<Auth><Kerberos xmlns="">false</Kerberos></Auth>`,
		`<DefaultPorts><HTTP>0</HTTP></DefaultPorts>`,
		`<DefaultPorts><HTTPS>65536</HTTPS></DefaultPorts>`,
		`<TrustedHosts>ok,<host/></TrustedHosts>`, `<TrustedHosts>*,other</TrustedHosts>`,
		`<TrustedHosts/><TrustedHosts>*</TrustedHosts>`, `<trustedhosts>*</trustedhosts>`,
		`<TrustedHosts xmlns="other">*</TrustedHosts>`, `unexpected text`,
	} {
		if cfg, err := ParseClientConfig([]byte(clientStart + body + "</Client>")); err == nil || cfg != (ClientConfig{}) {
			t.Errorf("accepted %s as %+v", body, cfg)
		}
	}
	for _, data := range []string{
		`<Client/>`, `<Auth/>`, `<Client xmlns="wrong"/>`, `<Client xmlns="wrong" xmlns="` + cfgXMLNS + `"/>`,
		clientStart + "</Client><Client/>", authStart + "</Auth>trailing",
		authStart + "<basic>true</basic></Auth>", authStart + "<Basic>t</Basic></Auth>",
		authStart + "<Basic>0</Basic><Basic>1</Basic></Auth>",
	} {
		if _, err := ParseClientConfig([]byte(data)); err == nil {
			t.Errorf("accepted client XML %s", data)
		}
		if _, err := ParseClientAuth([]byte(data)); err == nil {
			t.Errorf("accepted auth XML %s", data)
		}
	}
}

func TestClientTrustedHosts(t *testing.T) {
	const ipv4 = "192.0.2.4"
	const ipv6 = "2001:db8::1"
	const example = "node.example.org"
	for _, tc := range []struct {
		list            string
		allowed, denied []string
	}{
		{"", nil, []string{example, ipv6}},
		{"*", []string{example, ipv6, ipv4}, []string{"", "host.", "user@example.org", "host:5985", "[::1]:443", "node/wsman"}},
		{"<local>", []string{"WinRM-Server", "FS_NODE", "a12345678901234"}, []string{example, ipv6, "[::1]", "127.0.0.1", "a123456789012345"}},
		{"NODE.EXAMPLE.org,*.Lab.example,WIN-*,*server", []string{example, "web.lab.EXAMPLE", "win-box", "mySERVER"},
			[]string{"badlab.example", "lab.example", "node.example.org.", "notwin-host", "server01"}},
		{"192.0.2.4,[2001:db8::1]", []string{ipv4, ipv6, "[2001:db8:0:0:0:0:0:1]"},
			[]string{"192.0.2.40", "2001:db8::2", "::ffff:192.0.2.4"}},
		{"192.*,*.4", nil, []string{ipv4}},
	} {
		cfg := DefaultClientConfig()
		cfg.TrustedHosts = tc.list
		if err := cfg.Validate(); err != nil {
			t.Errorf("rejected %q: %v", tc.list, err)
		}
		for _, host := range tc.allowed {
			if !cfg.TrustsHost(host) {
				t.Errorf("%q should trust %q", tc.list, host)
			}
		}
		for _, host := range tc.denied {
			if cfg.TrustsHost(host) {
				t.Errorf("%q unexpectedly trusts %q", tc.list, host)
			}
		}
	}
}

func TestClientTrustedHostsRejectMalformed(t *testing.T) {
	cfg := DefaultClientConfig()
	for _, entry := range []string{
		"", "*", "**", "*mid*", "a*b", "<LOCAL>", "node.", ".node", "a..b", "-node", "bad name",
		"user@host", "host:80", "https://host", "bad\nname", "host%00", "host/path", "host?param", "host#part",
		"127.0.0.999", "127.1", "0x7f000001", "[127.0.0.1]", "[::1]:5985", "fe80::1%eth0", "Kerberos",
	} {
		cfg.TrustedHosts = "allowed," + entry
		if cfg.Validate() == nil || cfg.TrustsHost("allowed") {
			t.Errorf("accepted malformed host list %q", cfg.TrustedHosts)
		}
		if _, err := xml.Marshal(cfg); err == nil {
			t.Errorf("serialized malformed host list %q", cfg.TrustedHosts)
		}
	}
}
