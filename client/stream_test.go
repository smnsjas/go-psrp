package client

import (
	"context"
	"io"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/smnsjas/go-psrpcore/messages"
	"github.com/smnsjas/go-psrpcore/pipeline"
	"github.com/smnsjas/go-psrpcore/runspace"
)

// Verify each output is available before the server sends the next record.
func TestExecuteStream_Streaming(t *testing.T) {
	// Setup mock backend
	pr, pw := io.Pipe()
	defer func() { _ = pr.Close() }()

	mockBackend := &MockBackend{
		PrepareFunc: func(ctx context.Context, p *pipeline.Pipeline, payload string) (io.Reader, func(), error) {
			return pr, func() { _ = pr.Close() }, nil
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

	defer func() { _ = pw.Close() }()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	stream, err := c.ExecuteStream(ctx, "echo 1; echo 2")
	if err != nil {
		t.Fatal(err)
	}
	server := pipelineFixture{pw, c.psrpPool.ID(), stream.pipeline.ID()}
	for _, want := range []int32{1, 2} {
		sendOutput(t, server, want)
		select {
		case msg, ok := <-stream.Output:
			if !ok || msg == nil {
				t.Fatal("stream closed before output")
			}
			got, err := stream.Decode(msg.Data)
			if err != nil || len(got) != 1 || got[0] != want {
				t.Fatalf("output %v, %v, want %d", got, err, want)
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	sendState(t, server, messages.PipelineStateCompleted)
	if err := stream.Wait(); err != nil {
		t.Fatal(err)
	}
}
