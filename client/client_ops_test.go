package client

import (
	"context"
	"errors"
	"io"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/smnsjas/go-psrp/powershell"
	"github.com/smnsjas/go-psrpcore/fragments"
	"github.com/smnsjas/go-psrpcore/messages"
	"github.com/smnsjas/go-psrpcore/pipeline"
	"github.com/smnsjas/go-psrpcore/runspace"
	"github.com/smnsjas/go-psrpcore/serialization"
)

// TestClient_Execute_Mock verifies Execute logic using mocked backend responses.
func TestClient_Execute_Mock(t *testing.T) {
	tests := []struct {
		name          string
		script        string
		setupMessages func(t *testing.T, w io.Writer)
		wantOutput    []interface{}
		wantErrMsg    string
	}{
		{
			name:   "Success_StringOutput",
			script: "Get-Date",
			setupMessages: func(t *testing.T, w io.Writer) {
				sendState(t, w, messages.RunspacePoolStateOpened, messages.PipelineStateRunning, nil)
				sendOutput(t, w, "ResultData")
				sendState(t, w, messages.RunspacePoolStateOpened, messages.PipelineStateCompleted, nil)
			},
			wantOutput: []interface{}{"ResultData"},
		},
		{
			name:   "Success_IntOutput",
			script: "1+1",
			setupMessages: func(t *testing.T, w io.Writer) {
				sendState(t, w, messages.RunspacePoolStateOpened, messages.PipelineStateRunning, nil)
				sendOutput(t, w, int32(2))
				sendState(t, w, messages.RunspacePoolStateOpened, messages.PipelineStateCompleted, nil)
			},
			// json unmarshal used by clixml might return float64 or int depending on flexible decoder
			// But internal decoder uses int32 for I32.
			wantOutput: []interface{}{int32(2)},
		},
		{
			name:   "Failure_PipelineFailed",
			script: "Throw 'Error'",
			setupMessages: func(t *testing.T, w io.Writer) {
				sendState(t, w, messages.RunspacePoolStateOpened, messages.PipelineStateRunning, nil)
				// Failed state (5)
				sendState(t, w, messages.RunspacePoolStateOpened, messages.PipelineStateFailed, nil)
			},
			wantErrMsg: "pipeline failed",
		},
		{
			name:   "Success_MultipleOutputs",
			script: "1,2",
			setupMessages: func(t *testing.T, w io.Writer) {
				sendState(t, w, messages.RunspacePoolStateOpened, messages.PipelineStateRunning, nil)
				sendOutput(t, w, int32(1))
				sendOutput(t, w, int32(2))
				sendState(t, w, messages.RunspacePoolStateOpened, messages.PipelineStateCompleted, nil)
			},
			wantOutput: []interface{}{int32(1), int32(2)},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			id := make(chan uuid.UUID, 1)
			pr, pw := io.Pipe()
			defer func() { _ = pr.Close() }() // Ensure cleanup if test fails early

			mockBackend := &MockBackend{
				PrepareFunc: func(ctx context.Context, p *pipeline.Pipeline, payload string) (io.Reader, func(), error) {
					id <- p.ID()
					return pr, func() { _ = pr.Close() }, nil
				},
			}

			c := &Client{
				config:    DefaultConfig(),
				backend:   mockBackend,
				connected: true,
				// Use dummy transport to allow Open logic if needed, but important part is StateOpened
				psrpPool:  runspace.New(&DummyReadWriter{}, uuid.New()),
				semaphore: newPoolSemaphore(1, 0, time.Second),
			}
			c.psrpPool.ResumeOpened()

			// Run Execute in a goroutine
			resultCh := make(chan *Result, 1)
			errCh := make(chan error, 1)

			go func() {
				// Use timeout context for safety
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel()
				res, err := c.Execute(ctx, tt.script)
				if err != nil {
					errCh <- err
				} else {
					resultCh <- res
				}
			}()

			// Send messages
			go func() {
				defer func() { _ = pw.Close() }()
				tt.setupMessages(t, pipelineFixture{pw, <-id})
			}()

			select {
			case res := <-resultCh:
				if tt.wantErrMsg != "" {
					assertFailedExecutionResult(t, res, tt.wantErrMsg)
				} else {
					assertExecutionOutput(t, res.Output, tt.wantOutput)
				}
			case err := <-errCh:
				if tt.wantErrMsg == "" {
					t.Errorf("Execute() unexpected error: %v", err)
				} else if !strings.Contains(err.Error(), tt.wantErrMsg) {
					t.Errorf("Execute() error = %v, want substring %q", err, tt.wantErrMsg)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("Execute() timed out")
			}
		})
	}
}

func assertFailedExecutionResult(t *testing.T, result *Result, wantErrMsg string) {
	t.Helper()
	if !result.HadErrors {
		t.Error("Execute() expected HadErrors=true")
	}
	for _, record := range result.Errors {
		if message, ok := record.(string); ok && strings.Contains(message, wantErrMsg) {
			return
		}
	}
	t.Errorf("Execute() Errors = %v, want substring %q", result.Errors, wantErrMsg)
}

func assertExecutionOutput(t *testing.T, got, want []any) {
	t.Helper()
	if len(got) != len(want) {
		t.Errorf("Output length = %d, want %d", len(got), len(want))
		return
	}
	for i, value := range got {
		if value != want[i] {
			t.Errorf("Output[%d] = %v (%T), want %v (%T)", i, value, value, want[i], want[i])
		}
	}
}

// TestClient_Connect_Mock tests Connect logic.
// Skipped: requires complex mock transport with serialization support for PSRP handshake.

// TestClient_Close_Mock tests Close logic.
func TestClient_Close_Mock(t *testing.T) {
	mockBackend := &MockBackend{
		CloseFunc: func(ctx context.Context) error {
			return nil
		},
	}
	c := &Client{
		config:    DefaultConfig(),
		backend:   mockBackend,
		connected: true,
		psrpPool:  runspace.New(&DummyReadWriter{}, uuid.New()),
		semaphore: newPoolSemaphore(1, 0, time.Second),
	}
	c.psrpPool.ResumeOpened()

	// 1. Success
	err := c.Close(context.Background())
	if err != nil {
		t.Errorf("Close() error = %v", err)
	}

	if c.IsConnected() {
		t.Error("IsConnected() should be false after Close")
	}

	// 2. Idempotent
	err = c.Close(context.Background())
	if err != nil {
		t.Errorf("Close() idempotent check failed: %v", err)
	}
}

// Helpers for creating PSRP fragments

func makeFragment(blob []byte) []byte {
	f := fragments.Fragment{ObjectID: 1, Start: true, End: true, Data: blob}
	encoded, err := f.Encode()
	if err != nil {
		panic(err)
	}
	return encoded
}

func sendState(t *testing.T, w io.Writer, _ messages.RunspacePoolState, pState messages.PipelineState, _ error) {
	// For unit tests, go-psrpcore supports sending a simple int32 as the state
	// See pipeline.go HandleMessage for MessageTypePipelineState

	val := int32(pState)

	ser := serialization.NewSerializer()
	objBytes, serErr := ser.Serialize(val)
	if serErr != nil {
		t.Fatalf("serialize state: %v", serErr)
	}

	msg := &messages.Message{
		Destination: messages.DestinationClient,
		Type:        messages.MessageTypePipelineState,
		RunspaceID:  uuid.New(), // Dummy
		PipelineID:  uuid.New(), // Dummy
		Data:        objBytes,
	}

	sendMsg(t, w, msg)
}

func sendOutput(t *testing.T, w io.Writer, data interface{}) {
	ser := serialization.NewSerializer()
	objBytes, err := ser.Serialize(data)
	if err != nil {
		t.Fatalf("serialize output: %v", err)
	}

	msg := &messages.Message{
		Destination: messages.DestinationClient,
		Type:        messages.MessageTypePipelineOutput,
		RunspaceID:  uuid.New(),
		PipelineID:  uuid.New(),
		Data:        objBytes,
	}

	sendMsg(t, w, msg)
}

type pipelineFixture struct {
	io.Writer
	id uuid.UUID
}

func sendMsg(t *testing.T, w io.Writer, msg *messages.Message) {
	if fixture, ok := w.(pipelineFixture); ok {
		msg.PipelineID = fixture.id
		msg.RunspaceID = uuid.Nil
	}
	blob, err := msg.Encode() // Use Encode() which returns ([]byte, error)
	if err != nil {
		t.Fatalf("encode message: %v", err)
	}
	frag := makeFragment(blob)
	_, err = w.Write(frag)
	if err != nil {
		t.Fatalf("write fragment: %v", err)
	}
}

func TestExecuteAsyncStartFailure(t *testing.T) {
	backend := &MockBackend{PrepareFunc: func(context.Context, *pipeline.Pipeline, string) (io.Reader, func(), error) {
		return nil, nil, errors.New("prepare failed")
	}}
	c := &Client{config: DefaultConfig(), backend: backend, connected: true, psrpPool: runspace.New(&DummyReadWriter{}, uuid.New())}
	c.psrpPool.ResumeOpened()
	for range 20 {
		_, err := c.ExecuteAsync(t.Context(), "example")
		if !errors.Is(err, ErrOutcomeUnknown) || !strings.Contains(err.Error(), "prepare failed") {
			t.Fatalf("missing prepare error: %v", err)
		}
	}
	if n := len(c.psrpPool.GetActivePipelineIDs()); n != 0 {
		t.Fatalf("failed starts left %d pipelines", n)
	}
	if err := c.psrpPool.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := c.ExecuteAsync(t.Context(), "example"); err == nil {
		t.Fatal("started command on closed pool")
	}
}

// DummyReadWriter helper
type DummyReadWriter struct {
	ReadFunc  func(p []byte) (n int, err error)
	WriteFunc func(p []byte) (n int, err error)
}

func (d *DummyReadWriter) Read(p []byte) (n int, err error) {
	if d.ReadFunc != nil {
		return d.ReadFunc(p)
	}
	return 0, io.EOF
}

func (d *DummyReadWriter) Write(p []byte) (n int, err error) {
	if d.WriteFunc != nil {
		return d.WriteFunc(p)
	}
	return len(p), nil
}

// TestClient_SaveLoadState_Func tests SaveState and LoadState with temp file.
func TestClient_SaveLoadState_Func(t *testing.T) {
	// Create temp dir
	tmpDir := t.TempDir()
	statePath := filepath.Join(tmpDir, "client_state.json")

	c := &Client{
		config:    DefaultConfig(),
		backend:   &MockBackend{ShellIDFunc: func() string { return "49264377-83f4-4bc2-894e-a0e32e7ea676" }},
		endpoint:  "https://example.org:5986/wsman",
		connected: true,
		psrpPool:  runspace.New(&DummyReadWriter{}, uuid.New()),
		poolID:    uuid.New(),
	}
	c.psrpPool.SetMessageID(100)
	c.config.Username = testUsername

	// 1. Save
	err := c.SaveState(statePath)
	if err != nil {
		t.Fatalf("SaveState() error = %v", err)
	}

	// 2. Load
	c2, err := LoadState(statePath)
	if err != nil {
		t.Fatalf("LoadState() error = %v", err)
	}

	if c2.PoolID != c.poolID.String() {
		t.Errorf("PoolID match failed: got %v, want %v", c2.PoolID, c.poolID)
	}
	if c2.MessageID != int64(100) {
		t.Errorf("MessageID match failed: got %v, want %v", c2.MessageID, int64(100))
	}
}

// TestClient_SessionMgmt_Mock tests session management functions.
func TestClient_SessionMgmt_Mock(t *testing.T) {
	mockBackend := &MockBackend{}
	c := &Client{
		config:    DefaultConfig(),
		backend:   mockBackend,
		connected: true,
		psrpPool:  runspace.New(&DummyReadWriter{}, uuid.New()),
	}
	c.config.Transport = TransportWSMan

	// Test Disconnect
	c.psrpPool.ResumeOpened()
	err := c.Disconnect(context.Background())
	if err != nil {
		t.Errorf("Disconnect() error = %v", err)
	}
	if c.IsConnected() {
		// Disconnect sets connected=false
		t.Error("Disconnect() should set connected=false")
	}

	// Test Reconnect
	// Reconnect calls backend.Connect
	c.poolID = uuid.New()
	c.backendFactory = func() (powershell.RunspaceBackend, error) { return mockBackend, nil }
	mockBackend.ReattachFunc = func(_ context.Context, pool *runspace.Pool, _ string) error { pool.ResumeOpened(); return nil }
	err = c.Reconnect(context.Background(), c.poolID.String())
	if err != nil {
		t.Errorf("Reconnect() error = %v", err)
	}
	if !c.IsConnected() {
		t.Error("Reconnect() should set connected=true")
	}
}
