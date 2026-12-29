package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/smnsjas/go-psrp/wsman"
	"github.com/smnsjas/go-psrp/wsman/transport"
)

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
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("<s:Envelope xmlns:s='http://www.w3.org/2003/05/soap-envelope'><s:Body>" + body + "</s:Body></s:Envelope>"))}, nil
	}}
	const endpoint = "https://example.org:5986/wsman"
	return &Client{config: DefaultConfig(), endpoint: endpoint, transport: tr, wsman: wsman.NewClient(endpoint, tr), semaphore: newPoolSemaphore(1, 0, 0)}
}

func TestCleanupRechecksShellStateAndOwnership(t *testing.T) {
	const candidate = "a4df520e-a094-4979-aa76-d6c1994e3072"
	shell := func(id, state, owner, uri string) string {
		return fmt.Sprintf("<Shell><ShellId>%s</ShellId><Owner>%s</Owner><State>%s</State><ResourceUri>%s</ResourceUri></Shell>", id, owner, state, uri)
	}
	const uri = wsman.ResourceURIPowerShell
	self := uuid.NewString()
	for _, tc := range []struct {
		name, latest string
		allow        bool
	}{
		{"eligible", shell(candidate, "Disconnected", "user", uri), true},
		{"reconnected", shell(candidate, "Connected", "user", uri), false},
		{"different owner", shell(candidate, "Disconnected", "other", uri), false},
		{"unknown state", shell(candidate, "", "user", uri), false},
		{"conflicting state", strings.Replace(shell(candidate, "Disconnected", "user", uri), "<State>", "<State>Connected</State><State>", 1), false},
		{"ambiguous", strings.Repeat(shell(candidate, "Disconnected", "user", uri), 2), false},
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
					return "<EnumerateResponse><Items/></EnumerateResponse>", nil
				}
				listings++
				items := tc.latest
				if listings == 1 {
					items = shell(candidate, "Disconnected", "user", uri) + shell(self, "Disconnected", "user", uri) + shell("active", "Connected", "user", uri) + shell("unknown", "", "user", uri) + shell("wrong", "Disconnected", "user", wsman.ResourceURIWinRS)
				}
				return "<EnumerateResponse><Items>" + items + "</Items></EnumerateResponse>", nil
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
