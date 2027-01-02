package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/smnsjas/go-psrp/wsman"
	"github.com/smnsjas/go-psrp/wsman/transport"
)

func wireShellCreated(id string) string {
	return `<ResourceCreated xmlns="` + wsman.NsTransfer + `"><ReferenceParameters xmlns="` + wsman.NsAddressing + `">
		<SelectorSet xmlns="` + wsman.NsWsman + `"><Selector Name="ShellId">` + id + `</Selector></SelectorSet>
		</ReferenceParameters></ResourceCreated>`
}

func wireEnvelope(body string) string {
	var header string
	switch body {
	case wsmanDeleteReply, wsmanDisconnectReply, wsman.ActionReconnectResponse:
		header = `<s:Header><Action xmlns="` + wsman.NsAddressing + `">` + body + `</Action></s:Header>`
		body = ""
	}
	return `<s:Envelope xmlns:s="` + wsman.NsSoap + `" xmlns:rsp="` + wsman.NsShell + `">` +
		header + "<s:Body>" + body + "</s:Body></s:Envelope>"
}

func wireEnumeration(items string) string {
	return `<EnumerateResponse xmlns="` + wsman.NsEnumeration + `"><Items xmlns="` + wsman.NsWsman + `">` +
		items + `</Items><EndOfSequence xmlns="` + wsman.NsWsman + `"/></EnumerateResponse>`
}

func wireShell(id, state, owner, uri string) string {
	return fmt.Sprintf(`<Shell xmlns="%s"><ShellId>%s</ShellId><Owner>%s</Owner><State>%s</State><ResourceUri>%s</ResourceUri></Shell>`,
		wsman.NsShell, id, owner, state, uri)
}

func fixtureWSMan(t *testing.T, handle func(context.Context, string) (string, error)) *Client {
	t.Helper()
	tr := transport.NewHTTPTransport()
	t.Cleanup(func() { _ = tr.Close() })
	tr.Client().Transport = &MockHTTPTransport{RoundTripFunc: func(req *http.Request) (*http.Response, error) {
		b, err := io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}
		body, err := handle(req.Context(), string(b))
		if err != nil {
			return nil, err
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(wireEnvelope(body)))}, nil
	}}
	const endpoint = "https://example.org:5986/wsman"
	return &Client{config: DefaultConfig(), endpoint: endpoint, transport: tr, wsman: wsman.NewClient(endpoint, tr), semaphore: newPoolSemaphore(1, 0, 0)}
}

func TestCleanupRechecksShellStateAndOwnership(t *testing.T) {
	const candidate = "a4df520e-a094-4979-aa76-d6c1994e3072"
	const uri = wsman.ResourceURIPowerShell
	self := uuid.NewString()
	for _, tc := range []struct {
		name, latest string
		allow        bool
	}{
		{"eligible", wireShell(candidate, "Disconnected", "user", uri), true},
		{"reconnected", wireShell(candidate, "Connected", "user", uri), false},
		{"different owner", wireShell(candidate, "Disconnected", "other", uri), false},
		{"unknown state", wireShell(candidate, "", "user", uri), false},
		{"conflicting state", strings.Replace(wireShell(candidate, "Disconnected", "user", uri), "<State>", "<State>Connected</State><State>", 1), false},
		{"ambiguous", strings.Repeat(wireShell(candidate, "Disconnected", "user", uri), 2), false},
		{"missing", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			listings, deletes := 0, 0
			c := fixtureWSMan(t, func(_ context.Context, body string) (string, error) {
				switch {
				case strings.Contains(body, wsman.ActionSignal):
					t.Fatal("cleanup sent Signal")
				case strings.Contains(body, wsman.ActionDelete):
					deletes++
					if !strings.Contains(body, candidate) {
						t.Fatal("removed wrong shell")
					}
					return wsmanDeleteReply, nil
				case strings.Contains(body, wsman.NsShell+"/Command"):
					if !strings.Contains(body, candidate) {
						t.Fatal("enumerated an ineligible shell")
					}
					return wireEnumeration(""), nil
				}
				listings++
				items := tc.latest
				if listings == 1 {
					items = wireShell(candidate, "Disconnected", "user", uri) + wireShell(self, "Disconnected", "user", uri) + wireShell("active", "Connected", "user", uri) + wireShell("unknown", "", "user", uri) + wireShell("wrong", "Disconnected", "user", wsman.ResourceURIWinRS)
				}
				return wireEnumeration(items), nil
			})
			c.backend = &MockBackend{ShellIDFunc: func() string { return self }}
			sessions, err := c.ListDisconnectedSessions(t.Context())
			if err != nil || len(sessions) != 1 || sessions[0].ShellID != candidate {
				t.Fatalf("sessions=%v, err=%v", sessions, err)
			}
			err = c.RemoveDisconnectedSession(t.Context(), sessions[0])
			if (err == nil) != tc.allow || deletes != map[bool]int{false: 0, true: 1}[tc.allow] || listings != 2 {
				t.Fatalf("deletes=%d, listings=%d, err=%v", deletes, listings, err)
			}
		})
	}
}

func TestDisconnectedCommandInventory(t *testing.T) {
	const detached, owner = "Disconnected", "user"
	first, second, other := uuid.NewString(), uuid.NewString(), uuid.NewString()
	shells := wireShell(first, detached, owner, wsman.ResourceURIPowerShell) +
		wireShell(other, detached, owner, asyncResourceURI) +
		wireShell(second, detached, owner, wsman.ResourceURIPowerShell)
	command := func(id string) string {
		return `<rsp:Command><rsp:CommandId>` + id + `</rsp:CommandId></rsp:Command>`
	}
	for _, duplicate := range []bool{false, true} {
		c := fixtureWSMan(t, func(_ context.Context, body string) (string, error) {
			switch {
			case strings.Contains(body, wsman.ActionPull) && strings.Contains(body, "next-page"):
				return `<PullResponse xmlns="` + wsman.NsEnumeration + `"><Items>` +
					command("job-2") + `</Items><EndOfSequence/></PullResponse>`, nil
			case !strings.Contains(body, wsman.NsShell+"/Command"):
				return wireEnumeration(shells), nil
			case strings.Contains(body, first):
				return `<EnumerateResponse xmlns="` + wsman.NsEnumeration + `">
					<EnumerationContext>next-page</EnumerationContext><Items xmlns="` + wsman.NsWsman + `">` +
					command("job-1") + "</Items></EnumerateResponse>", nil
			case strings.Contains(body, second):
				if duplicate {
					return wireEnumeration(strings.Repeat(command("job-3"), 2)), nil
				}
				return wireEnumeration(command("job-3")), nil
			default:
				return "", errors.New("unexpected inventory request")
			}
		})
		got, err := c.ListDisconnectedSessions(t.Context())
		if duplicate {
			if err == nil || got != nil {
				t.Fatalf("returned ambiguous or incomplete inventory %v, err=%v", got, err)
			}
			continue
		}
		want := []DisconnectedSession{
			{ShellID: first, Owner: owner, State: detached, Pipelines: []DisconnectedPipeline{{"job-1"}, {"job-2"}}},
			{ShellID: second, Owner: owner, State: detached, Pipelines: []DisconnectedPipeline{{"job-3"}}},
		}
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("inventory=%v, err=%v", got, err)
		}
	}
}

func TestReconnectSessionLocales(t *testing.T) {
	pool, shell := uuid.New(), uuid.NewString()
	opts := wsman.RequestOptions{Locale: "fr-FR", DataLocale: "it-IT"}
	c := fixtureWSMan(t, func(context.Context, string) (string, error) {
		return "", errors.New("unexpected network request during snapshot")
	})
	c.poolID, c.config.WSManOptions = pool, opts
	c.backend = &MockBackend{ShellIDFunc: func() string { return shell }}
	path := filepath.Join(t.TempDir(), "session.json")
	if err := c.SaveState(path); err != nil {
		t.Fatal(err)
	}
	state, err := LoadState(path)
	if err != nil || state.Locale != opts.Locale || state.DataLocale != opts.DataLocale {
		t.Fatalf("locale round trip: %v, %v", state, err)
	}
	for _, mismatch := range []wsman.RequestOptions{{Locale: opts.Locale}, {Locale: "en-US", DataLocale: opts.DataLocale}} {
		other := fixtureWSMan(t, func(context.Context, string) (string, error) {
			t.Fatal("contacted the server with mismatched locales")
			return "", nil
		})
		other.config.WSManOptions = mismatch
		if err := other.ReconnectSession(t.Context(), state); err == nil {
			t.Fatal("accepted mismatched locales")
		}
	}
	f := &streamWSManFixture{t: t, poolID: pool}
	dst := fixtureWSMan(t, func(ctx context.Context, body string) (string, error) {
		if !strings.Contains(body, `<w:Locale xml:lang="fr-FR"`) || !strings.Contains(body, `<p:DataLocale xml:lang="it-IT"`) {
			t.Error("lost shell languages during reattachment")
		}
		return f.handle(ctx, body)
	})
	dst.config.WSManOptions = opts
	dst.wsman, err = wsman.NewClientWithOptions(dst.endpoint, dst.transport, opts)
	if err != nil {
		t.Fatal(err)
	}
	reconnectWithSetupContext(t, dst, state)
	if err := dst.CloseWithStrategy(t.Context(), CloseStrategyForce); err != nil {
		t.Fatal(err)
	}
}

func TestSessionStateRejectsPathsAndTargetMismatch(t *testing.T) {
	id := uuid.NewString()
	state := &SessionState{PoolID: uuid.NewString(), VMID: uuid.NewString(), Transport: TransportNameHvSocket, PipelineIDs: []string{strings.ToUpper(id)}, OutputIDs: map[string]string{id: id}}
	jobs, err := validateState(state)
	if err != nil || jobs[id].outputID != id {
		t.Fatalf("normalization: %v", err)
	}
	state.OutputPaths = map[string]string{id: "$(Write-Output 'unsafe')"}
	if _, err := validateState(state); err == nil {
		t.Fatal("accepted raw recovery paths")
	}
	state.OutputPaths = nil
	state.OutputIDs[id] = "$(Get-Date)"
	if _, err := validateState(state); err == nil {
		t.Fatal("accepted executable output ID")
	}
	state.OutputIDs[id] = id
	c := fixtureWSMan(t, func(context.Context, string) (string, error) {
		t.Fatal("contacted untrusted target")
		return "", errors.New("unexpected request")
	})
	if err := c.ReconnectSession(t.Context(), state); err == nil {
		t.Fatal("accepted mixed transport")
	}
	state = &SessionState{PoolID: uuid.NewString(), ShellID: uuid.NewString(), Transport: TransportNameWSMan, Endpoint: "https://other.invalid:5986/wsman", ResourceURI: c.buildResourceURI()}
	if err := c.ReconnectSession(t.Context(), state); err == nil {
		t.Fatal("accepted different host")
	}
	state.Endpoint = c.endpoint
	state.ResourceURI += "/other"
	if err := c.ReconnectSession(t.Context(), state); err == nil {
		t.Fatal("accepted different endpoint")
	}
}

func TestAtomicPrivateSessionState(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	if err := os.WriteFile(path, []byte("old"), 0644); err != nil { // #nosec G306 -- intentionally simulate an old permissive file
		t.Fatal(err)
	}
	c := &Client{config: Config{Transport: TransportHvSocket, VMID: uuid.NewString()}, poolID: uuid.New()}
	if err := c.SaveState(path); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != testWindowsGOOS && info.Mode().Perm() != 0600 {
		t.Fatalf("unsafe state mode %v", info.Mode())
	}
	for _, data := range []string{"{} {}", strings.Repeat(" ", maxStateBytes+1), `{"transport":"hvsocket","extra":"test"}`} {
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadState(path); err == nil {
			t.Fatal("invalid state accepted")
		}
	}
}

func TestWSManDefaultPorts(t *testing.T) {
	const server = "server"
	const tlsEndpoint = "https://server:5986/wsman"
	for _, tc := range []struct {
		target string
		config Config
		want   string
	}{
		{server, Config{}, "http://server:5985/wsman"},
		{server, Config{UseTLS: true}, tlsEndpoint},
		{"https://server", Config{}, tlsEndpoint},
		{server, Config{UseTLS: true, Port: 8443}, "https://server:8443/wsman"},
		{"http://server:8080", Config{Port: 8181}, "http://server:8080/wsman"},
	} {
		got, err := endpointURL(tc.target, tc.config)
		if err != nil || got.String() != tc.want {
			t.Errorf("endpointURL(%q) = %v, %v, want %s", tc.target, got, err, tc.want)
		}
	}
}

func TestFinalEndpointPolicy(t *testing.T) {
	cfg := DefaultConfig()
	cfg.AuthType = AuthBasic
	cfg.Username, cfg.Password = testUsername, testPassword
	for _, host := range []string{"http://example.org", "https://user@example.org", "https://example.org:0", "https://example.org/#x", "ftp://example.org", "host/path"} {
		if _, err := New(host, cfg); err == nil {
			t.Errorf("accepted unsafe endpoint %q", host)
		}
	}
	for _, kind := range []AuthType{AuthBasic, AuthNTLM} {
		cfg.AuthType = kind
		cfg.UseTLS = false
		if _, err := New("example.org", cfg); err == nil {
			t.Errorf("accepted unprotected auth %d", kind)
		}
		cfg.UseTLS = true
		cfg.InsecureSkipVerify = true
		if _, err := New("example.org", cfg); err == nil {
			t.Errorf("accepted unverified auth %d", kind)
		}
		cfg.InsecureSkipVerify = false
	}
	cfg.ConfigurationName = "../invalid"
	if _, err := New("example.org", cfg); err == nil {
		t.Error("invalid endpoint name accepted")
	}
}

func TestExplicitKerberosConfigErrorDoesNotSelectNTLM(t *testing.T) {
	if runtime.GOOS == testWindowsGOOS {
		t.Skip("native SSPI does not use krb5.conf")
	}
	cfg := DefaultConfig()
	cfg.Username, cfg.Password = testUsername, testPassword
	cfg.Krb5ConfPath = filepath.Join(t.TempDir(), "missing.conf")
	if _, err := New("example.org", cfg); err == nil {
		t.Fatal("explicit configuration error silently selected another provider")
	}
}
