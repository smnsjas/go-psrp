package powershell

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/smnsjas/go-psrp/wsman"
)

// mockWSManClient is a test double for WSMan operations.
type mockWSManClient struct {
	sendData    []byte
	receiveData []byte
	receiveDone bool
}

func (m *mockWSManClient) Send(_ context.Context, _ *wsman.EndpointReference, _, _ string, data []byte) error {
	m.sendData = append(m.sendData, data...)
	return nil
}

func (m *mockWSManClient) Receive(_ context.Context, _ *wsman.EndpointReference, _ string) (*wsman.ReceiveResult, error) {
	return &wsman.ReceiveResult{
		Stdout: m.receiveData,
		Done:   m.receiveDone,
	}, nil
}

const (
	mockShellID   = "test-shell-id"
	mockCommandID = "cmd-id"
)

func dummyEPR() *wsman.EndpointReference {
	return &wsman.EndpointReference{
		Address: "http://localhost:5985/wsman",
		Selectors: []wsman.Selector{
			{Name: "ShellId", Value: mockShellID},
		},
	}
}

// TestAdapter_Write verifies data is sent via WSMan Send.
func TestAdapter_Write(t *testing.T) {
	mock := &mockWSManClient{}
	adapter := NewAdapter(mock, dummyEPR(), "command-id")

	data := []byte("test-psrp-fragment")
	n, err := adapter.Write(data)
	if err != nil {
		t.Fatalf("Write failed: %v", err)
	}

	if n != len(data) {
		t.Errorf("Write returned %d, want %d", n, len(data))
	}

	if !bytes.Equal(mock.sendData, data) {
		t.Errorf("sendData = %q, want %q", mock.sendData, data)
	}
}

// TestAdapter_Read verifies data is received via WSMan Receive.
func TestAdapter_Read(t *testing.T) {
	mock := &mockWSManClient{
		receiveData: []byte("response-data"),
		receiveDone: false,
	}
	adapter := NewAdapter(mock, dummyEPR(), "command-id")

	buf := make([]byte, 1024)
	n, err := adapter.Read(buf)
	if err != nil {
		t.Fatalf("Read failed: %v", err)
	}

	if n != len(mock.receiveData) {
		t.Errorf("Read returned %d, want %d", n, len(mock.receiveData))
	}

	if !bytes.Equal(buf[:n], mock.receiveData) {
		t.Errorf("buf = %q, want %q", buf[:n], mock.receiveData)
	}
}

// TestAdapter_Read_EOF verifies EOF when command completes.
func TestAdapter_Read_EOF(t *testing.T) {
	mock := &mockWSManClient{
		receiveData: nil,
		receiveDone: true,
	}
	adapter := NewAdapter(mock, dummyEPR(), "command-id")

	buf := make([]byte, 1024)
	_, err := adapter.Read(buf)
	if err != io.EOF {
		t.Errorf("Read error = %v, want io.EOF", err)
	}
}

// TestAdapter_Read_BufferedData verifies buffered data is returned first.
func TestAdapter_Read_BufferedData(t *testing.T) {
	mock := &mockWSManClient{
		receiveData: []byte("more-data"),
	}
	adapter := NewAdapter(mock, dummyEPR(), "command-id")

	// First read should get initial data
	buf := make([]byte, 5) // Smaller than response
	n, err := adapter.Read(buf)
	if err != nil {
		t.Fatalf("First Read failed: %v", err)
	}
	if n != 5 {
		t.Errorf("First Read returned %d, want 5", n)
	}

	// Update mock for second read
	copy(mock.receiveData, "overwritten")

	// The unread bytes come from the first response.
	n, err = adapter.Read(buf)
	if err != nil {
		t.Fatalf("Second Read failed: %v", err)
	}
	if string(buf[:n]) != "data" {
		t.Errorf("second read = %q", buf[:n])
	}
}

// TestAdapter_Context verifies context cancellation.
func TestAdapter_Context(t *testing.T) {
	mock := &mockWSManClient{}
	adapter := NewAdapter(mock, dummyEPR(), "command-id")

	ctx, cancel := context.WithCancel(t.Context())
	adapter.SetContext(ctx)
	cancel()
	if _, err := adapter.Read(make([]byte, 1)); !errors.Is(err, context.Canceled) {
		t.Errorf("read returned %v, want cancellation", err)
	}
}

var _ io.ReadWriter = (*Adapter)(nil)

func TestCommandReader(t *testing.T) {
	for _, tc := range []struct {
		name      string
		transport bool
	}{{"adapter", false}, {"transport", true}} {
		t.Run(tc.name, func(t *testing.T) {
			var calls int
			client := &mockTransportClient{receiveFunc: func(context.Context, *wsman.EndpointReference, string) (*wsman.ReceiveResult, error) {
				calls++
				switch calls {
				case 1:
					return &wsman.ReceiveResult{}, nil
				case 2:
					return &wsman.ReceiveResult{Stdout: []byte("final"), CommandState: wsman.NsShell + "/CommandState/Done"}, nil
				default:
					return nil, io.ErrUnexpectedEOF
				}
			}}
			var r io.Reader = NewAdapter(client, dummyEPR(), mockCommandID)
			if tc.transport {
				r = NewWSManTransport(client, dummyEPR(), mockCommandID)
			}
			if n, err := r.Read(nil); n != 0 || err != nil || calls != 0 {
				t.Errorf("empty read = (%d, %v), polls=%d", n, err, calls)
			}
			buf := make([]byte, 2)
			if n, err := r.Read(buf); n != 2 || err != nil || string(buf) != "fi" {
				t.Fatalf("first read = (%q, %v)", buf[:n], err)
			}
			rest, err := io.ReadAll(r)
			if err != nil || string(rest) != "nal" || calls != 2 {
				t.Fatalf("remaining data = (%q, %v), polls=%d", rest, err, calls)
			}
		})
	}
}

func TestAdapterWriteDuringReceive(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	started := make(chan struct{})
	input := make(chan struct{})
	client := &mockTransportClient{
		receiveFunc: func(ctx context.Context, _ *wsman.EndpointReference, _ string) (*wsman.ReceiveResult, error) {
			close(started)
			select {
			case <-input:
				return &wsman.ReceiveResult{Done: true}, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		},
		sendFunc: func(context.Context, *wsman.EndpointReference, string, string, []byte) error {
			close(input)
			return nil
		},
	}
	a := NewAdapter(client, dummyEPR(), mockCommandID)
	a.SetContext(ctx)
	readDone := make(chan error, 1)
	go func() {
		_, err := a.Read(make([]byte, 1))
		readDone <- err
	}()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("receive did not start")
	}
	if _, err := a.Write([]byte("input")); err != nil {
		t.Error(err)
	}
	if err := <-readDone; err != io.EOF {
		t.Fatalf("read returned %v", err)
	}
}

func TestCommandReaderRejectsBadResponses(t *testing.T) {
	for _, tc := range []struct {
		name   string
		result *wsman.ReceiveResult
		err    error
	}{
		{"partial", &wsman.ReceiveResult{Stdout: []byte("gap")}, io.ErrUnexpectedEOF},
		{"nil response", nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := &mockTransportClient{receiveFunc: func(context.Context, *wsman.EndpointReference, string) (*wsman.ReceiveResult, error) {
				return tc.result, tc.err
			}}
			a := NewWSManTransport(client, dummyEPR(), mockCommandID)
			n, err := a.Read(make([]byte, 4))
			if n != 0 || err == nil || tc.err != nil && !errors.Is(err, tc.err) {
				t.Fatalf("bad response read = %d, %v", n, err)
			}
		})
	}
}
