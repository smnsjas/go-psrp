package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/smnsjas/go-psrp/client"
	"github.com/smnsjas/go-psrp/wsman"
	"github.com/smnsjas/go-psrp/wsman/transport"
	"github.com/smnsjas/go-psrpcore/messages"
)

const (
	copyFlag           = "-copy"
	scriptFlag         = "-script"
	cleanupFlag        = "-cleanup"
	saveSessionFlag    = "-save-session"
	restoreSessionFlag = "-restore-session"
	stateFile          = "example.json"
)

func TestCLITransferHelp(t *testing.T) {
	output := captureCLIStderr(t, func() {
		if status := run([]string{"-help"}); status != 0 {
			t.Errorf("help status = %d, want 0", status)
		}
	})
	for _, label := range []string{copyFlag, "-fetch", "-no-overwrite", "262144 WSMan, 1048576 HvSocket"} {
		if !strings.Contains(output, label) {
			t.Errorf("help is missing %q", label)
		}
	}
}

func TestCLIRejectsInvalidSettingsBeforeConnection(t *testing.T) {
	const (
		retentionFlag    = "-logrotate-max-files"
		levelFlag        = "-loglevel"
		rotationUsage    = "Invalid log rotation"
		wsmanRequired    = "require WSMan"
		dateScript       = "Get-Date"
		copySpec         = `./local=>C:\Temp\file`
		chunkFlag        = "-chunk-size"
		concurrencyFlag  = "-test-concurrency"
		missingServer    = "-server is required"
		concurrencyUsage = "runs its own"
		reconnectPair    = "-reconnect and -poolid"
		oneOperation     = "Choose one operation"
	)
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"nonpositive log size", []string{"-logrotate-max-size", "0"}, rotationUsage},
		{"negative log retention", []string{retentionFlag, "-1"}, rotationUsage},
		{"no log backups", []string{retentionFlag, "0", levelFlag, "WARN"}, missingServer},
		{"invalid log level", []string{levelFlag, "nonsense"}, "Invalid log level"},
		{"unrecognized argument", []string{"stray", scriptFlag, dateScript}, "positional arguments"},
		{"ignored save", []string{saveSessionFlag, stateFile, scriptFlag, dateScript}, "-save-session requires"},
		{"disconnect and save", []string{"-disconnect", saveSessionFlag, stateFile, scriptFlag, dateScript}, missingServer},
		{"async save", []string{"-async", saveSessionFlag, stateFile, scriptFlag, dateScript}, missingServer},
		{"save restored", []string{restoreSessionFlag, stateFile, saveSessionFlag, stateFile}, missingServer},
		{"WinRS over Hyper-V", []string{hvSocketFlag, "-cmd", scriptFlag, dateScript}, wsmanRequired},
		{"events over Hyper-V", []string{hvSocketFlag, subscribeFlag, subscribeQuery}, wsmanRequired},
		{"unused VM ID", []string{"-vmid", "unused"}, "-vmid requires"},
		{"invalid chunk size", []string{copyFlag, copySpec, chunkFlag, "-1"}, "Invalid transfer settings"},
		{"integer chunk size", []string{copyFlag, copySpec, chunkFlag, "1MB"}, "invalid value"},
		{"valid transfer shape", []string{copyFlag, copySpec, chunkFlag, "262144"}, missingServer},
		{"restore target required", []string{restoreSessionFlag, stateFile}, missingServer},
		{"recovery requires state", []string{"-recover", "some-id"}, "-recover requires -restore-session"},
		{"replay opt in", []string{scriptFlag, dateScript, "-retry-attempts", "2"}, "and -idempotent"},
		{"invalid concurrency", []string{concurrencyFlag, "-1"}, concurrencyUsage},
		{"ignored script", []string{concurrencyFlag, "2", scriptFlag, "ignored"}, concurrencyUsage},
		{"cleanup requires listing", []string{cleanupFlag}, "-cleanup requires -list-sessions"},
		{"missing pool", []string{"-reconnect", "shell"}, reconnectPair},
		{"missing shell", []string{"-poolid", "pool"}, reconnectPair},
		{"input requires script", []string{"-test-single", "1"}, "require a synchronous PowerShell -script"},
		{"benchmark with script", []string{"-bench-input", "1", scriptFlag, dateScript}, oneOperation},
		{"cleanup with script", []string{"-list-sessions", cleanupFlag, scriptFlag, dateScript}, oneOperation},
	} {
		t.Run(tc.name, func(t *testing.T) {
			output := captureCLIStderr(t, func() {
				if status := run(tc.args); status != 2 {
					t.Errorf("run status = %d, want 2", status)
				}
			})
			if !strings.Contains(output, tc.want) {
				t.Errorf("stderr = %q, want %q", output, tc.want)
			}
		})
	}
}

func TestCLIExecutionErrorsDoNotPrintCommand(t *testing.T) {
	const canary = "test-script-canary-only"
	output := captureCLIStderr(t, func() {
		printExecutionError("Execute script", fmt.Errorf("%w: %s", client.ErrOutcomeUnknown, canary))
		printExecutionError("Recover pipeline output", errors.New(canary))
	})
	if strings.Contains(output, canary) || !strings.Contains(output, "remote outcome is unknown") {
		t.Errorf("stderr = %q", output)
	}
}

func checkPrivateCacheDirectory(t *testing.T, destination string) {
	t.Helper()
	parent, err := os.Stat(filepath.Dir(destination))
	if err != nil {
		t.Fatal(err)
	}
	if !onWindows && parent.Mode().Perm()&0077 != 0 {
		t.Errorf("cache directory mode = %o", parent.Mode().Perm())
	}
}

func TestCredentialCacheExportCleanup(t *testing.T) {
	for _, tc := range []struct {
		name string
		fail bool
	}{{"success", false}, {"partial export", true}} {
		t.Run(tc.name, func(t *testing.T) {
			var copiedPath string
			path, cleanup, err := exportCredentialCache(t.Context(), "API:example", func(_ context.Context, source, destination string) error {
				copiedPath = destination
				if source != "API:example" {
					t.Errorf("cache source = %s", source)
				}
				checkPrivateCacheDirectory(t, destination)
				if err := os.WriteFile(destination, []byte("synthetic cache"), 0600); err != nil {
					return err
				}
				if tc.fail {
					return fmt.Errorf("partial export")
				}
				return nil
			})
			if tc.fail {
				if err == nil || path != "" {
					t.Errorf("partial export returned %q, %v", path, err)
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = cleanup() })
				info, err := os.Stat(path)
				if err != nil {
					t.Fatal(err)
				}
				if !onWindows && info.Mode().Perm() != 0600 {
					t.Errorf("temporary credentials mode = %o", info.Mode().Perm())
				}
				if err := cleanup(); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := os.Stat(filepath.Dir(copiedPath)); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("temporary credential directory remains: %v", err)
			}
		})
	}
}

func TestCredentialCacheKeepsUserFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "existing")
	if err := os.WriteFile(path, []byte("synthetic cache"), 0600); err != nil {
		t.Fatal(err)
	}
	result, cleanup, err := resolveCredentialCache(t.Context(), "FILE:"+path, true, false)
	if err != nil || result != "FILE:"+path {
		t.Fatalf("resolveCredentialCache = %q, %v", result, err)
	}
	if err := cleanup(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("user-supplied credential cache was removed: %v", err)
	}
}

func captureCLIStderr(t *testing.T, run func()) string {
	t.Helper()
	file, err := os.CreateTemp(t.TempDir(), "stderr")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	original := os.Stderr
	os.Stderr = file
	defer func() { os.Stderr = original }()
	run()
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	output, err := io.ReadAll(file)
	if err != nil {
		t.Fatal(err)
	}
	return string(output)
}

func TestCountInputRequestsIncludesSplitBatchAndEnd(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body><SendResponse xmlns="`+wsman.NsShell+`"/></s:Body></s:Envelope>`)
	}))
	defer server.Close()
	wc := wsman.NewClient(server.URL, transport.NewHTTPTransport(transport.WithProxy("direct")))
	defer func() { _ = wc.Close() }()
	epr := &wsman.EndpointReference{ResourceURI: wsman.ResourceURIPowerShell}
	var requests atomic.Int64
	ctx := traceInputRequests(t.Context(), &requests)
	items := make([][]byte, 101)
	for i := range items {
		items[i] = []byte("item")
	}
	if err := wc.SendMulti(ctx, epr, "id", "stdin", items); err != nil {
		t.Fatal(err)
	}
	if err := wc.Send(ctx, epr, "id", "stdin", []byte("end")); err != nil {
		t.Fatal(err)
	}
	if got := requests.Load(); got != 3 {
		t.Fatalf("input HTTP requests = %d, want 3", got)
	}
}

func TestDrainInputOutputPreservesFirstError(t *testing.T) {
	out := make(chan *messages.Message, 3)
	out <- nil
	out <- &messages.Message{Data: []byte("<Objs><S>first</S><S>second</S></Objs>")}
	out <- &messages.Message{Data: []byte("<malformed")}
	close(out)

	want := errors.New("output writer failed")
	var calls int
	err := drainInputOutput(&client.StreamResult{Output: out}, func(value any) error {
		calls++
		if value != "first" {
			t.Errorf("unexpected output %v", value)
		}
		return want
	})
	if !errors.Is(err, want) || calls != 1 || len(out) != 0 {
		t.Fatalf("drain returned %v with %d calls and %d unread messages", err, calls, len(out))
	}
}
