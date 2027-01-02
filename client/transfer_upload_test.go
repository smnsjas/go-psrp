package client

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/smnsjas/go-psrpcore/fragments"
	"github.com/smnsjas/go-psrpcore/messages"
	"github.com/smnsjas/go-psrpcore/pipeline"
	"github.com/smnsjas/go-psrpcore/runspace"
	"github.com/smnsjas/go-psrpcore/serialization"
)

func TestCopyFileWithResultUpload(t *testing.T) {
	const content = transferFixtureFirstChunk + "ef"
	chunks := []string{transferFixtureFirstChunk, "ef"}
	hash := func(value string) string { return fmt.Sprintf("%X", sha256.Sum256([]byte(value))) }
	create := uploadFixtureStep{script: ".Write($proof", result: remoteTransferOK}
	write := uploadFixtureStep{script: "$input | ForEach-Object", result: int64(len(content))}
	publish := uploadFixtureStep{script: "::Move($stage, $path", result: remoteTransferOK}
	cleanup := uploadFixtureStep{script: "::Delete($stage)", result: remoteTransferOK}
	ownedCleanup := uploadFixtureStep{script: "if ($owned) { [IO.File]::Delete($stage) }", result: remoteTransferOK}
	verify := func(digest string) uploadFixtureStep {
		return uploadFixtureStep{script: "Get-FileHash -Algorithm SHA256 -LiteralPath $stage", result: digest}
	}
	for _, tc := range []struct {
		name        string
		content     string
		verify      bool
		steps       []uploadFixtureStep
		cancelStage bool
		shrink      bool
		wantChunks  []string
		wantErr     string
	}{
		{name: "exact chunks verified", content: content, verify: true, steps: []uploadFixtureStep{create, write, verify(hash(content)), publish}, wantChunks: chunks},
		{name: "exact chunks unverified", content: content, steps: []uploadFixtureStep{create, write, publish}, wantChunks: chunks},
		{name: "empty verified without input", verify: true, steps: []uploadFixtureStep{create, verify(hash("")), publish}},
		{name: "checksum mismatch preserves destination", content: content, verify: true, steps: []uploadFixtureStep{create, write, verify(hash("bad")), cleanup}, wantChunks: chunks, wantErr: checksumMismatchText},
		{name: "short acknowledgement preserves destination", content: content, steps: []uploadFixtureStep{create, {script: write.script, result: int64(5)}, cleanup}, wantChunks: chunks, wantErr: "remote acknowledged 5 bytes, want 6"},
		{name: "short local read sends no data", content: content, shrink: true, steps: []uploadFixtureStep{create, write, cleanup}, wantErr: "unexpected EOF"},
		{name: "missing creation acknowledgement", content: content, steps: []uploadFixtureStep{{script: create.script}, ownedCleanup}, wantErr: unexpectedResultCountText},
		{name: "connection lost after create", content: content, steps: []uploadFixtureStep{{script: create.script, dropReply: true}, ownedCleanup}, wantErr: "outcome unknown"},
		{name: "caller canceled after create", content: content, cancelStage: true, steps: []uploadFixtureStep{{script: create.script, dropReply: true}, ownedCleanup}, wantErr: context.Canceled.Error()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "source")
			if err := os.WriteFile(path, []byte(tc.content), 0600); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			client, fixture := newUploadFixture(t, tc.steps)
			if tc.cancelStage {
				fixture.onFirstInputClose = cancel
			}
			if tc.shrink {
				fixture.onSecondPipeline = func() {
					if err := os.Truncate(path, 1); err != nil {
						t.Fatal(err)
					}
				}
			}
			var progress int64
			result, err := client.CopyFileWithResult(ctx, path, `C:\protected\destination.txt`,
				WithChunkSize(4), WithChunkTimeout(time.Second), WithMaxConcurrency(1),
				WithChecksumVerification(tc.verify), WithNoOverwrite(true),
				WithProgressCallback(func(bytes, _ int64) { progress = bytes }))
			if tc.wantErr == "" {
				want := FileTransferResult{BytesTransferred: int64(len(tc.content)), Verified: tc.verify}
				if err != nil || result != want {
					t.Errorf("copy = %+v, %v; want %+v", result, err, want)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.wantErr) || result != (FileTransferResult{}) {
				t.Errorf("copy = %+v, %v; want error %q", result, err, tc.wantErr)
			}
			assertUploadData(t, fixture, len(tc.steps), tc.wantChunks, progress)
			if tc.wantErr != "" && fixture.published {
				t.Error("failed upload attempted to publish the destination")
			}
		})
	}
}

func assertUploadData(t *testing.T, fixture *uploadFixture, wantCalls int, wantChunks []string, progress int64) {
	t.Helper()
	if fixture.calls != wantCalls {
		t.Errorf("pipeline calls = %d, want %d", fixture.calls, wantCalls)
	}
	if !slices.Equal(fixture.chunks, wantChunks) {
		t.Errorf("upload input chunks = %q, want %q", fixture.chunks, wantChunks)
	}
	if want := int64(len(strings.Join(wantChunks, ""))); progress != want {
		t.Errorf("progress = %d, want %d actual transmitted bytes", progress, want)
	}
}

type uploadFixtureStep struct {
	script    string
	result    any
	dropReply bool
}

type uploadFixture struct {
	poolID            uuid.UUID
	t                 *testing.T
	assembler         *fragments.Assembler
	steps             []uploadFixtureStep
	calls             int
	chunks            []string
	eof               chan struct{}
	published         bool
	onFirstInputClose func()
	onSecondPipeline  func()
}

func newUploadFixture(t *testing.T, steps []uploadFixtureStep) (*Client, *uploadFixture) {
	t.Helper()
	fixture := &uploadFixture{t: t, poolID: uuid.New(), assembler: fragments.NewOrderedAssembler(64 << 10), steps: steps}
	backend := &MockBackend{PrepareFunc: fixture.prepare}
	client := &Client{
		config:    DefaultConfig(),
		backend:   backend,
		connected: true,
		psrpPool:  runspace.New(&DummyReadWriter{WriteFunc: fixture.write}, fixture.poolID),
		semaphore: newPoolSemaphore(1, 0, time.Second),
	}
	client.psrpPool.ResumeOpened()
	return client, fixture
}

func (f *uploadFixture) prepare(ctx context.Context, p *pipeline.Pipeline, _ string) (io.Reader, func(), error) {
	if f.calls >= len(f.steps) {
		f.t.Errorf("unexpected upload pipeline %d", f.calls+1)
		return nil, nil, fmt.Errorf("unexpected upload pipeline")
	}
	step := f.steps[f.calls]
	f.calls++
	if f.calls == 2 && f.onSecondPipeline != nil {
		f.onSecondPipeline()
	}
	f.eof = make(chan struct{})
	var queue bytes.Buffer
	if !step.dropReply {
		writer := pipelineFixture{&queue, f.poolID, p.ID()}
		if step.result != nil {
			sendOutput(f.t, writer, step.result)
		}
		sendState(f.t, writer, messages.PipelineStateCompleted)
	}
	return &uploadFixtureReply{ctx: ctx, endInput: f.eof, queue: queue}, func() {}, nil
}

func (f *uploadFixture) write(data []byte) (int, error) {
	reader := bytes.NewReader(data)
	for reader.Len() > 0 {
		frag, err := fragments.Read(reader)
		if err != nil {
			return 0, err
		}
		complete, payload, err := f.assembler.Add(frag)
		frag.Release()
		if err != nil {
			return 0, err
		}
		if !complete {
			continue
		}
		msg, err := messages.Decode(payload)
		if err != nil {
			return 0, err
		}
		if err := f.onMessage(msg); err != nil {
			return 0, err
		}
	}
	return len(data), nil
}

func (f *uploadFixture) onMessage(msg *messages.Message) error {
	switch msg.Type {
	case messages.MessageTypeCreatePipeline:
		script := string(msg.Data)
		f.published = f.published || strings.Contains(script, "::Move($stage, $path")
		if wanted := f.steps[f.calls-1].script; !strings.Contains(script, wanted) {
			f.t.Errorf("pipeline %d is missing command marker %q", f.calls, wanted)
			return fmt.Errorf("wrong upload command")
		}
	case messages.MessageTypePipelineInput:
		decoder := serialization.NewDeserializer()
		values, err := decoder.Deserialize(msg.Data)
		decoder.Close()
		if err != nil || len(values) != 1 {
			return fmt.Errorf("invalid upload input: %v", err)
		}
		chunk, ok := values[0].([]byte)
		if !ok {
			return fmt.Errorf("upload input has type %T", values[0])
		}
		f.chunks = append(f.chunks, string(chunk))
	case messages.MessageTypeEndOfPipelineInput:
		if f.calls == 1 && f.onFirstInputClose != nil {
			f.onFirstInputClose()
		}
		close(f.eof)
	}
	return nil
}

type uploadFixtureReply struct {
	ctx      context.Context
	endInput <-chan struct{}
	queue    bytes.Buffer
}

func (r *uploadFixtureReply) Read(data []byte) (int, error) {
	select {
	case <-r.ctx.Done():
		return 0, r.ctx.Err()
	case <-r.endInput:
		return r.queue.Read(data)
	}
}
