package winrs

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/smnsjas/go-psrp/wsman"
	"github.com/smnsjas/go-psrp/wsman/transport"
)

const (
	shellIDSelector = "ShellId"
	mockShellID     = "test-shell-id"
	mockCommandID   = "server-id"
	mockOutput      = "test output\n"
)

type argumentTransport struct {
	*wsman.Client
	line string
}

func (m *argumentTransport) Command(_ context.Context, _ *wsman.EndpointReference, _ string, args string) (string, error) {
	m.line = args
	return mockCommandID, nil
}

func TestStartCommandArgs(t *testing.T) {
	// Embedding Client must not bypass a custom transport's Command override.
	wire := new(argumentTransport)
	shell := &Shell{transport: wire}
	id, err := shell.startCommand(t.Context(), "cmd.exe", []string{"/c", "echo two words"})
	if err != nil || id != mockCommandID || wire.line != "/c echo two words" {
		t.Fatalf("id = %q, args = %q, error = %v", id, wire.line, err)
	}
}

// mockTransport implements Transport for testing.
type mockTransport struct {
	createFn  func(ctx context.Context, options map[string]string, xml string) (*wsman.EndpointReference, error)
	commandFn func(ctx context.Context, epr *wsman.EndpointReference, cmdID, args string) (string, error)
	sendFn    func(ctx context.Context, epr *wsman.EndpointReference, cmdID, stream string, data []byte) error
	receiveFn func(ctx context.Context, epr *wsman.EndpointReference, cmdID string) (*wsman.ReceiveResult, error)
	signalFn  func(ctx context.Context, epr *wsman.EndpointReference, cmdID, code string) error
	deleteFn  func(ctx context.Context, epr *wsman.EndpointReference) error
}

func (m *mockTransport) Create(ctx context.Context, options map[string]string, xml string) (*wsman.EndpointReference, error) {
	if m.createFn != nil {
		return m.createFn(ctx, options, xml)
	}
	return &wsman.EndpointReference{
		Selectors: []wsman.Selector{{Name: shellIDSelector, Value: mockShellID}},
	}, nil
}

func (m *mockTransport) Command(ctx context.Context, epr *wsman.EndpointReference, cmdID, args string) (string, error) {
	if m.commandFn != nil {
		return m.commandFn(ctx, epr, cmdID, args)
	}
	return cmdID, nil
}

func (m *mockTransport) Send(ctx context.Context, epr *wsman.EndpointReference, cmdID, stream string, data []byte) error {
	if m.sendFn != nil {
		return m.sendFn(ctx, epr, cmdID, stream, data)
	}
	return nil
}

func (m *mockTransport) Receive(ctx context.Context, epr *wsman.EndpointReference, cmdID string) (*wsman.ReceiveResult, error) {
	if m.receiveFn != nil {
		return m.receiveFn(ctx, epr, cmdID)
	}
	return &wsman.ReceiveResult{
		Stdout:   []byte(mockOutput),
		Stderr:   []byte{},
		ExitCode: 0,
		Done:     true,
	}, nil
}

func (m *mockTransport) Signal(ctx context.Context, epr *wsman.EndpointReference, cmdID, code string) error {
	if m.signalFn != nil {
		return m.signalFn(ctx, epr, cmdID, code)
	}
	return nil
}

func (m *mockTransport) Delete(ctx context.Context, epr *wsman.EndpointReference) error {
	if m.deleteFn != nil {
		return m.deleteFn(ctx, epr)
	}
	return nil
}

func TestNewShell(t *testing.T) {
	tests := []struct {
		name    string
		opts    []Option
		wantErr bool
	}{
		{
			name:    "default options",
			opts:    nil,
			wantErr: false,
		},
		{
			name:    "working directory requires shell settings support",
			opts:    []Option{WithWorkingDirectory("C:\\temp")},
			wantErr: true,
		},
		{
			name:    "with codepage",
			opts:    []Option{WithCodepage(65001)},
			wantErr: false,
		},
		{
			name:    "with no profile",
			opts:    []Option{WithNoProfile()},
			wantErr: false,
		},
		{
			name:    "environment requires shell settings support",
			opts:    []Option{WithEnvironment(map[string]string{"VAR": "value"})},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mock := &mockTransport{}
			shell, err := NewShell(context.Background(), mock, tt.opts...)
			if (err != nil) != tt.wantErr {
				t.Errorf("NewShell() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if err == nil {
				if shell.ID() != mockShellID {
					t.Errorf("shell.ID() = %q, want %q", shell.ID(), mockShellID)
				}
				if err := shell.Close(context.Background()); err != nil {
					t.Errorf("shell.Close() error = %v", err)
				}
			}
		})
	}
}

func TestNewShell_NilTransport(t *testing.T) {
	_, err := NewShell(context.Background(), nil)
	if err == nil {
		t.Error("NewShell(nil) expected error, got nil")
	}
}

func TestShell_Run(t *testing.T) {
	mock := &mockTransport{}
	shell, err := NewShell(context.Background(), mock)
	if err != nil {
		t.Fatalf("NewShell() error = %v", err)
	}
	defer func() {
		if closeErr := shell.Close(context.Background()); closeErr != nil {
			t.Errorf("Close error: %v", closeErr)
		}
	}()

	proc, err := shell.Run(context.Background(), "dir", "/b")
	if err != nil {
		t.Fatalf("Run() error = %v", err)
	}

	if string(proc.Stdout()) != mockOutput {
		t.Errorf("Stdout = %q, want %q", proc.Stdout(), mockOutput)
	}
	if proc.ExitCode() != 0 {
		t.Errorf("ExitCode = %d, want 0", proc.ExitCode())
	}
}

func TestShell_Run_EmptyExecutable(t *testing.T) {
	mock := &mockTransport{}
	shell, err := NewShell(context.Background(), mock)
	if err != nil {
		t.Fatalf("NewShell() error = %v", err)
	}
	defer func() {
		if closeErr := shell.Close(context.Background()); closeErr != nil {
			t.Errorf("Close error: %v", closeErr)
		}
	}()

	_, err = shell.Run(context.Background(), "")
	if err != ErrInvalidExecutable {
		t.Errorf("Run(\"\") error = %v, want %v", err, ErrInvalidExecutable)
	}
}

func TestShell_ClosedShell(t *testing.T) {
	mock := &mockTransport{}
	shell, err := NewShell(context.Background(), mock)
	if err != nil {
		t.Fatalf("NewShell() error = %v", err)
	}

	// Close the shell
	if err := shell.Close(context.Background()); err != nil {
		t.Fatalf("Close() error = %v", err)
	}

	// Try to run command on closed shell
	_, err = shell.Run(context.Background(), "dir")
	if err != ErrShellClosed {
		t.Errorf("Run on closed shell error = %v, want %v", err, ErrShellClosed)
	}

	// Close again should be no-op
	if err := shell.Close(context.Background()); err != nil {
		t.Errorf("Double Close() error = %v", err)
	}
}

func TestProcess_Signal(t *testing.T) {
	signalCalled := false
	mock := &mockTransport{
		signalFn: func(_ context.Context, _ *wsman.EndpointReference, _, code string) error {
			signalCalled = true
			if code != wsman.SignalCtrlC {
				t.Errorf("Signal code = %q, want %q", code, wsman.SignalCtrlC)
			}
			return nil
		},
	}
	shell, err := NewShell(context.Background(), mock)
	if err != nil {
		t.Fatalf("NewShell() error = %v", err)
	}
	defer func() {
		if closeErr := shell.Close(context.Background()); closeErr != nil {
			t.Errorf("Close error: %v", closeErr)
		}
	}()

	proc, err := shell.Start(context.Background(), "ping", "-t", "localhost")
	if err != nil {
		t.Fatalf("Start() error = %v", err)
	}

	if err := proc.Signal(context.Background(), wsman.SignalCtrlC); err != nil {
		t.Errorf("Signal() error = %v", err)
	}

	if !signalCalled {
		t.Error("Signal() did not call transport.Signal")
	}
}

func TestShellCloseRetriesFailedDelete(t *testing.T) {
	calls := 0
	transport := &mockTransport{deleteFn: func(context.Context, *wsman.EndpointReference) error {
		calls++
		if calls == 1 {
			return io.ErrUnexpectedEOF
		}
		return &wsman.Fault{Subcode: "wsman:InvalidSelectors"}
	}}
	shell, err := NewShell(t.Context(), transport)
	if err != nil {
		t.Fatal(err)
	}
	if err := shell.Close(t.Context()); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("first close returned %v", err)
	}
	if _, err := shell.Start(t.Context(), "cmd.exe"); !errors.Is(err, ErrShellClosed) {
		t.Fatalf("start during pending cleanup returned %v", err)
	}
	for range 2 {
		if err := shell.Close(t.Context()); err != nil {
			t.Fatalf("repeated close returned %v", err)
		}
	}
	if calls != 2 {
		t.Fatalf("delete called %d times", calls)
	}
}

func TestRunKeepsPartialOutputAndTerminalError(t *testing.T) {
	calls := 0
	transport := &mockTransport{receiveFn: func(context.Context, *wsman.EndpointReference, string) (*wsman.ReceiveResult, error) {
		calls++
		return &wsman.ReceiveResult{Stdout: []byte("partial"), Stderr: []byte("diagnostic")}, io.ErrUnexpectedEOF
	}}
	transport.signalFn = func(context.Context, *wsman.EndpointReference, string, string) error {
		t.Error("unexpected signal after incomplete response")
		return nil
	}
	shell, err := NewShell(t.Context(), transport)
	if err != nil {
		t.Fatal(err)
	}
	proc, err := shell.Run(t.Context(), "cmd.exe")
	if !errors.Is(err, io.ErrUnexpectedEOF) || proc == nil {
		t.Fatalf("run result=%v err=%v", proc, err)
	}
	if string(proc.Stdout()) != "partial" || string(proc.Stderr()) != "diagnostic" || proc.ExitCode() != -1 {
		t.Fatal("lost partial output or reported success when status was unknown")
	}
	if err := proc.Wait(t.Context()); !errors.Is(err, io.ErrUnexpectedEOF) || calls != 1 {
		t.Fatalf("repeated wait made %d receives and returned %v", calls, err)
	}
}

// A Receive timeout is an idle poll. Even when both output streams have
// ended, only a final command state permits release (MS-WSMV 3.1.4.14).
func TestRunPollsUntilCommandDone(t *testing.T) {
	const desired = "stdout stderr"
	steps := []struct {
		action, want, reply string
	}{
		{wsman.ActionCommand, "cmd.exe", `<r:CommandResponse><r:CommandId>server-id</r:CommandId></r:CommandResponse>`},
		{wsman.ActionReceive, desired, `<s:Fault><s:Code><s:Value>s:Receiver</s:Value></s:Code>
			<s:Reason><s:Text xml:lang="en-US">idle</s:Text></s:Reason>
			<s:Detail><WSManFault xmlns="http://schemas.microsoft.com/wbem/wsman/1/wsmanfault" Code="2150858793"/></s:Detail></s:Fault>`},
		{wsman.ActionReceive, desired, `<r:ReceiveResponse>
			<r:Stream Name="stdout" CommandId="server-id" End="true">YQ==</r:Stream>
			<r:Stream Name="stderr" CommandId="server-id" End="1">Yg==</r:Stream>
			<r:CommandState CommandId="server-id" State="Pending"/></r:ReceiveResponse>`},
		{wsman.ActionReceive, desired, `<r:ReceiveResponse><r:CommandState CommandId="server-id" State="Done">
			<r:ExitCode>7</r:ExitCode></r:CommandState></r:ReceiveResponse>`},
		{wsman.ActionSignal, wsman.SignalTerminate, `<r:SignalResponse/>`},
	}
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		i := int(calls.Add(1)) - 1
		if i >= len(steps) {
			t.Error("unexpected request after Signal")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		step := steps[i]
		data, err := io.ReadAll(req.Body)
		body := string(data)
		if err != nil || !strings.Contains(body, step.action) || !strings.Contains(body, step.want) ||
			(i > 0 && !strings.Contains(body, `CommandId="server-id"`)) {
			t.Errorf("unexpected request at step %d: %s (%v)", i, body, err)
		}
		if strings.HasPrefix(step.reply, "<s:Fault>") {
			w.WriteHeader(http.StatusInternalServerError)
		}
		_, _ = io.WriteString(w, `<s:Envelope xmlns:s="`+wsman.NsSoap+`" xmlns:r="`+wsman.NsShell+`"><s:Body>`+step.reply+`</s:Body></s:Envelope>`)
	}))
	defer server.Close()
	client := wsman.NewClient(server.URL, transport.NewHTTPTransport())
	defer func() { _ = client.Close() }()
	epr := &wsman.EndpointReference{ResourceURI: wsman.ResourceURIWinRS, Selectors: []wsman.Selector{{Name: shellIDSelector, Value: mockShellID}}}
	shell := &Shell{transport: client, epr: epr, gate: make(chan struct{}, 1)}
	p, err := shell.Run(t.Context(), "cmd.exe")
	if err != nil {
		t.Fatal(err)
	}
	if p.ExitCode() != 7 || string(p.Stdout()) != "a" || string(p.Stderr()) != "b" || int(calls.Load()) != len(steps) {
		t.Fatalf("exit=%d stdout=%q stderr=%q requests=%d", p.ExitCode(), p.Stdout(), p.Stderr(), calls.Load())
	}
}

func TestProcessCompletion(t *testing.T) {
	for _, tt := range []struct {
		name                  string
		result                wsman.ReceiveResult
		receiveErr, signalErr error
	}{
		{name: "success", result: wsman.ReceiveResult{Done: true}},
		{name: "negative exit", result: wsman.ReceiveResult{Done: true, ExitCode: -1}},
		{name: "omitted status", result: wsman.ReceiveResult{Done: true, ExitCode: -1, ExitCodeMissing: true}},
		{name: "missing exit", result: wsman.ReceiveResult{CommandState: wsman.NsShell + "/CommandState/Done"}},
		{name: "failed signal", result: wsman.ReceiveResult{Done: true, ExitCode: 7}, signalErr: io.ErrClosedPipe},
		{name: "partial final output", result: wsman.ReceiveResult{Done: true, ExitCode: 1}, receiveErr: io.ErrUnexpectedEOF, signalErr: io.ErrClosedPipe},
	} {
		t.Run(tt.name, func(t *testing.T) {
			reads, signals := 0, 0
			transport := &mockTransport{
				commandFn: func(context.Context, *wsman.EndpointReference, string, string) (string, error) {
					return mockCommandID, nil
				},
				receiveFn: func(context.Context, *wsman.EndpointReference, string) (*wsman.ReceiveResult, error) {
					reads++
					if reads == 1 {
						return &wsman.ReceiveResult{}, nil
					}
					tt.result.Stdout = []byte("final")
					return &tt.result, tt.receiveErr
				},
				signalFn: func(_ context.Context, _ *wsman.EndpointReference, id, code string) error {
					signals++
					if reads != 2 || id != mockCommandID || code != wsman.SignalTerminate {
						t.Errorf("signal after %d reads, id=%q, code=%q", reads, id, code)
					}
					return tt.signalErr
				},
			}
			shell, err := NewShell(t.Context(), transport)
			if err != nil {
				t.Fatal(err)
			}
			p, err := shell.Run(t.Context(), "cmd.exe")
			checkCompletion(t, p, err, tt.result, tt.receiveErr, tt.signalErr)
			if again := p.Wait(t.Context()); again != err || signals != 1 || reads != 2 {
				t.Errorf("second Wait returned %v, signals=%d, reads=%d", again, signals, reads)
			}
		})
	}
}

func checkCompletion(t *testing.T, p *Process, err error, result wsman.ReceiveResult, receiveErr, signalErr error) {
	t.Helper()
	wantKnown := result.Done && !result.ExitCodeMissing
	wantErr := !wantKnown || receiveErr != nil || signalErr != nil
	if (err != nil) != wantErr || p == nil {
		t.Fatalf("Run returned %v, want error=%t", err, wantErr)
	}
	for _, want := range []error{receiveErr, signalErr} {
		if want != nil && !errors.Is(err, want) {
			t.Errorf("Run error %v lost %v", err, want)
		}
	}
	if code, known := p.ExitStatus(); known != wantKnown || code != result.ExitCode || string(p.Stdout()) != "final" {
		t.Errorf("exit=(%d,%t), stdout=%q", code, known, p.Stdout())
	}
}

func TestSetResultWithoutExitCode(t *testing.T) {
	p := Process{receiveSlot: make(chan struct{}, 1)}
	p.SetResult(&wsman.ReceiveResult{CommandState: "Done", Stdout: []byte("last")})
	if !p.Done() || p.ExitCode() != -1 || string(p.Stdout()) != "last" {
		t.Fatal("missing final output or incorrectly reported exit status")
	}
	if err := p.Wait(t.Context()); !errors.Is(err, ErrCommandFailed) {
		t.Fatalf("missing status: %v", err)
	}
}

func TestStartRejectsInvalidServerID(t *testing.T) {
	shell, err := NewShell(t.Context(), &mockTransport{commandFn: func(context.Context, *wsman.EndpointReference, string, string) (string, error) {
		return "invalid id", nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := shell.Start(t.Context(), "cmd.exe"); err == nil {
		t.Error("accepted invalid command ID")
	}
}

func TestStreamReleasesCommandOnFinalCallbackError(t *testing.T) {
	signals := 0
	shell, err := NewShell(t.Context(), &mockTransport{signalFn: func(ctx context.Context, _ *wsman.EndpointReference, _, _ string) error {
		if _, ok := ctx.Deadline(); !ok || ctx.Err() != nil {
			t.Error("final signal requires a live, bounded cleanup context")
		}
		signals++
		return io.ErrClosedPipe
	}})
	if err != nil {
		t.Fatal(err)
	}
	p, err := shell.Start(t.Context(), "cmd.exe")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	err = p.Stream(ctx, func(stdout, stderr []byte) error {
		cancel()
		if string(stdout) != mockOutput || len(stderr) != 0 {
			t.Error("unexpected stream data")
		}
		return io.ErrShortWrite
	})
	if !errors.Is(err, io.ErrShortWrite) || !errors.Is(err, io.ErrClosedPipe) || signals != 1 {
		t.Fatalf("Stream returned %v, signals=%d", err, signals)
	}
	if !p.Done() || p.ExitCode() != 0 || len(p.Stdout()) != 0 {
		t.Error("incorrect streamed result")
	}
	if err := p.Send(t.Context(), nil); !errors.Is(err, ErrProcessDone) {
		t.Errorf("Send returned %v", err)
	}
}

func TestIdleTimeoutPrecision(t *testing.T) {
	for _, tt := range []struct {
		d    time.Duration
		want string
	}{
		{30 * time.Minute, "PT1800S"},
		{time.Nanosecond, "PT0.001S"},
		{1500 * time.Millisecond, "PT1.500S"},
		{time.Second - time.Nanosecond, "PT1S"},
	} {
		if got := formatDuration(tt.d); got != tt.want {
			t.Errorf("formatDuration(%v) = %s, want %s", tt.d, got, tt.want)
		}
	}
}
