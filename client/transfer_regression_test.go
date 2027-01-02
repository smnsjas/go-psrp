package client

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/uuid"
	"github.com/smnsjas/go-psrp/powershell"
	"github.com/smnsjas/go-psrpcore/messages"
	"github.com/smnsjas/go-psrpcore/pipeline"
	"github.com/smnsjas/go-psrpcore/runspace"
)

const (
	checksumMismatchText      = "checksum mismatch"
	unexpectedResultCountText = "expected one remote transfer result"
	invalidFileSizeText       = "invalid file size"
	invalidDecodedChunkText   = "invalid decoded chunk length"
	transferFixtureFirstChunk = "abcd"
	remoteStageTestName       = ".psrp-transfer-test"
	remoteStageTestOwner      = "owned-test-stage"
)

func TestFetchFileTransferPublication(t *testing.T) {
	hash := func(value string) string { return fmt.Sprintf("%X", sha256.Sum256([]byte(value))) }
	chunk := func(value string) []any { return []any{base64.StdEncoding.EncodeToString([]byte(value))} }
	tests := []struct {
		name                string
		outputs             [][]any
		want                string
		wantErr             string
		verify              bool
		noOverwrite         bool
		wantPartialProgress int64
	}{
		{name: "multiple chunks verified", outputs: [][]any{{int64(6)}, chunk(transferFixtureFirstChunk), chunk("ef"), {hash("abcdef")}, {int64(6)}}, want: "abcdef", verify: true},
		{name: "empty verified", outputs: [][]any{{int64(0)}, {hash("")}, {int64(0)}}, verify: true},
		{name: "empty mismatch", outputs: [][]any{{int64(0)}, {hash("different")}}, wantErr: checksumMismatchText, verify: true},
		{name: "missing size", outputs: [][]any{nil}, wantErr: unexpectedResultCountText},
		{name: "duplicate size", outputs: [][]any{{int64(4), int64(5)}}, wantErr: unexpectedResultCountText},
		{name: "negative size", outputs: [][]any{{int64(-1)}}, wantErr: "negative file size"},
		{name: "size with trailing data", outputs: [][]any{{"4 extra"}}, wantErr: invalidFileSizeText},
		{name: "fractional size", outputs: [][]any{{1.5}}, wantErr: invalidFileSizeText},
		{name: "size above limit", outputs: [][]any{{int64(7)}}, wantErr: "file too large"},
		{name: "short chunk", outputs: [][]any{{int64(4)}, chunk("a")}, wantErr: "invalid encoded chunk length"},
		{name: "oversized chunk", outputs: [][]any{{int64(4)}, chunk("abcde")}, wantErr: invalidDecodedChunkText},
		{name: "short later chunk", wantPartialProgress: 4, outputs: [][]any{{int64(6)}, chunk(transferFixtureFirstChunk), chunk("e")}, wantErr: invalidDecodedChunkText},
		{name: "remote file grows", outputs: [][]any{{int64(4)}, chunk(transferFixtureFirstChunk), {int64(5)}}, wantErr: "remote source size changed"},
		{name: "missing hash", outputs: [][]any{{int64(4)}, chunk(transferFixtureFirstChunk), nil}, wantErr: "get remote SHA256", verify: true},
		{name: "malformed hash", outputs: [][]any{{int64(4)}, chunk(transferFixtureFirstChunk), {strings.Repeat("x", 64)}}, wantErr: "invalid remote SHA256", verify: true},
		{name: "mismatched hash", outputs: [][]any{{int64(4)}, chunk("abce"), {hash(transferFixtureFirstChunk)}}, wantErr: checksumMismatchText, verify: true},
		{name: "existing destination protected", outputs: [][]any{{int64(4)}}, wantErr: "already exists", noOverwrite: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "existing")
			if err := os.WriteFile(path, []byte("original"), 0600); err != nil {
				t.Fatal(err)
			}
			client, calls := newTransferTestClient(t, tc.outputs)
			var transferred int64
			result, err := client.FetchFileWithResult(t.Context(), `C:\literal[1].txt`, path,
				WithChunkSize(4), WithMaxFileSize(6), WithChunkTimeout(time.Second),
				WithChecksumVerification(tc.verify), WithNoOverwrite(tc.noOverwrite),
				WithProgressCallback(func(bytes, _ int64) { transferred = bytes }))
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("FetchFileWithResult returned %v, want error containing %q", err, tc.wantErr)
				}
				if result != (FileTransferResult{}) {
					t.Errorf("failed result = %+v", result)
				}
				assertTransferContents(t, path, "original")
			} else {
				want := FileTransferResult{BytesTransferred: int64(len(tc.want)), Verified: tc.verify}
				if err != nil || result != want {
					t.Fatalf("FetchFileWithResult = %+v, %v; want %+v", result, err, want)
				}
				if transferred != want.BytesTransferred {
					t.Errorf("progress reached %d, want %d", transferred, want.BytesTransferred)
				}
				assertTransferContents(t, path, tc.want)
			}
			if tc.wantPartialProgress > 0 && transferred != tc.wantPartialProgress {
				t.Errorf("progress after rejecting a chunk = %d, want %d", transferred, tc.wantPartialProgress)
			}
			if *calls != len(tc.outputs) {
				t.Errorf("remote commands = %d, want %d", *calls, len(tc.outputs))
			}
			assertOnlyTransferDestination(t, dir, filepath.Base(path))
		})
	}
}

func assertOnlyTransferDestination(t *testing.T, dir, name string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 || entries[0].Name() != name {
		t.Fatalf("destination directory = %v, error %v", entries, err)
	}
}

func newTransferTestClient(t *testing.T, outputs [][]any) (*Client, *int) {
	t.Helper()
	calls := 0
	poolID := uuid.New()
	backend := &MockBackend{
		PrepareFunc: func(_ context.Context, pl *pipeline.Pipeline, _ string) (io.Reader, func(), error) {
			if calls >= len(outputs) {
				return nil, nil, fmt.Errorf("unexpected remote transfer command %d", calls+1)
			}
			data := outputs[calls]
			calls++
			reader, writer := io.Pipe()
			go func() {
				defer func() { _ = writer.Close() }()
				for _, value := range data {
					sendOutput(t, pipelineFixture{writer, poolID, pl.ID()}, value)
				}
				sendState(t, pipelineFixture{writer, poolID, pl.ID()}, messages.PipelineStateCompleted)
			}()
			return reader, func() { _ = reader.Close() }, nil
		},
	}
	client := &Client{
		config:    DefaultConfig(),
		backend:   backend,
		connected: true,
		psrpPool:  runspace.New(&DummyReadWriter{}, poolID),
		semaphore: newPoolSemaphore(1, 0, time.Second),
	}
	client.psrpPool.ResumeOpened()
	return client, &calls
}

func TestLocalTransferStageNoReplaceAtPublication(t *testing.T) {
	path := filepath.Join(t.TempDir(), "destination")
	stage, err := createLocalTransferStage(path, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(stage.cleanup)
	if _, err := stage.file.WriteString("transfer"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("racing writer"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := stage.publish(t.Context(), 8, true); !errors.Is(err, os.ErrExist) {
		t.Fatalf("publish returned %v, want existence error", err)
	}
	assertTransferContents(t, path, "racing writer")
}

func TestTransferRejectsInvalidOptionsBeforeIO(t *testing.T) {
	client := &Client{config: DefaultConfig()}
	for _, option := range []FileTransferOption{
		WithChunkSize(0), WithChunkSize(-1), WithChunkSize(1 << 30), WithMaxConcurrency(0), WithMaxConcurrency(99),
		WithChunkTimeout(-1), WithTimeout(-1), WithMaxFileSize(-2), WithCompression(true), nil,
	} {
		if _, err := client.CopyFileWithResult(t.Context(), "missing", `C:\unused`, option); err == nil || errors.Is(err, os.ErrNotExist) {
			t.Errorf("CopyFileWithResult: expected option validation error, got %v", err)
		}
		if _, err := client.FetchFileWithResult(t.Context(), `C:\unused`, "missing", option); err == nil || strings.Contains(err.Error(), "remote") {
			t.Errorf("FetchFileWithResult: expected option validation error, got %v", err)
		}
	}
}

func TestTransferDetectsShortLocalRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "source")
	if err := os.WriteFile(path, []byte(transferFixtureFirstChunk), 0600); err != nil {
		t.Fatal(err)
	}
	file, err := os.Open(path) // #nosec G304 -- test-owned temporary file
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = file.Close() })
	before, err := file.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(path, 1); err != nil {
		t.Fatal(err)
	}
	if err := readTransferChunk(file, make([]byte, 4), 0); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("readTransferChunk returned %v", err)
	}
	if err := os.Truncate(path, 5); err != nil {
		t.Fatal(err)
	}
	if err := checkTransferSource(file, before); err == nil {
		t.Fatal("growing upload source was accepted")
	}
}

func transferPowerShell(t *testing.T) string {
	t.Helper()
	pwsh, err := exec.LookPath("pwsh")
	if err != nil && runtime.GOOS == "windows" {
		pwsh, err = exec.LookPath("powershell.exe")
	}
	if err != nil {
		t.Skip("PowerShell is unavailable")
	}
	return pwsh
}

func TestRemoteTransferStagePowerShell(t *testing.T) {
	pwsh := transferPowerShell(t)
	path := filepath.Join(t.TempDir(), "destination[1]'literal")
	stage := remoteTransferStage{destination: path, name: remoteStageTestName, owner: remoteStageTestOwner}
	stagePath := filepath.Join(filepath.Dir(path), stage.name)
	if err := os.WriteFile(path, []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := runTransferPowerShell(t.Context(), pwsh, remoteCreateStageScript(stage, 5, true)); err == nil {
		t.Fatal("existing remote destination was accepted with no overwrite")
	}
	if _, err := os.Stat(stagePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("preexisting remote destination created staging file: %v", err)
	}
	run := func(script string) string {
		t.Helper()
		output, err := runTransferPowerShell(t.Context(), pwsh, script)
		if err != nil {
			t.Fatalf("run generated script: %v", err)
		}
		return output
	}
	if got := run(remoteCreateStageScript(stage, 5, false)); got != remoteTransferOK {
		t.Fatalf("create output = %q", got)
	}
	if _, err := runTransferPowerShell(t.Context(), pwsh, ",([byte[]](9)) | & {"+remoteWriteRangeScript(stage, 0, 2)+"}"); err == nil {
		t.Fatal("remote writer accepted an incomplete range")
	}
	writeTransferRanges(t, pwsh, stage)
	assertTransferContents(t, path, "original")
	assertTransferContents(t, stagePath, "ABCDE"+stage.owner)
	if got, want := run(stage.hashScript(5)), fmt.Sprintf("%X", sha256.Sum256([]byte("ABCDE"))); got != want {
		t.Errorf("staged hash = %q, want %q", got, want)
	}
	assertTransferContents(t, stagePath, "ABCDE")
	if _, err := runTransferPowerShell(t.Context(), pwsh, remotePublishStageScript(stage, 5, true, true)); err == nil {
		t.Fatal("remote destination was replaced with no overwrite")
	}
	assertTransferContents(t, path, "original")
	if got := run(remotePublishStageScript(stage, 5, true, false)); got != remoteTransferOK {
		t.Fatalf("publish output = %q", got)
	}
	assertTransferContents(t, path, "ABCDE")
	if got := run(remoteReadChunkScript(path, 5, 2, 3)); got != "Q0RF" {
		t.Errorf("read output = %q, want Q0RF", got)
	}
	hashScript := remoteTransferScript(path, transferHashScript("$path"))
	if got, want := run(hashScript), fmt.Sprintf("%X", sha256.Sum256([]byte("ABCDE"))); got != want {
		t.Errorf("literal-path hash = %q, want %q", got, want)
	}
}

func writeTransferRanges(t *testing.T, pwsh string, stage remoteTransferStage) {
	t.Helper()
	var workers sync.WaitGroup
	for _, work := range []struct {
		input          string
		offset, length int64
	}{{"65,66", 0, 2}, {"67,68,69", 2, 3}} {
		workers.Go(func() {
			script := ",([byte[]](" + work.input + ")) | & {" + remoteWriteRangeScript(stage, work.offset, work.length) + "}"
			if output, err := runTransferPowerShell(t.Context(), pwsh, script); err != nil || output != fmt.Sprint(work.length) {
				t.Errorf("write range at %d: %q, %v", work.offset, output, err)
			}
		})
	}
	workers.Wait()
}

func TestRemoteTransferUnacknowledgedStageCleanupPowerShell(t *testing.T) {
	pwsh := transferPowerShell(t)
	dir := t.TempDir()
	stage := remoteTransferStage{destination: filepath.Join(dir, "destination"), name: remoteStageTestName, owner: remoteStageTestOwner}
	stagePath := filepath.Join(dir, stage.name)
	const size = 5
	foreign := "ABCDE" + strings.Repeat("x", len(stage.owner))
	if err := os.WriteFile(stage.destination, []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(stagePath, []byte(foreign), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := runTransferPowerShell(t.Context(), pwsh, remoteCreateStageScript(stage, size, false)); err == nil {
		t.Fatal("CreateNew accepted a preexisting stage")
	}
	if _, err := runTransferPowerShell(t.Context(), pwsh, stage.cleanupScript(size, false)); err != nil {
		t.Fatal(err)
	}
	assertTransferContents(t, stagePath, foreign)
	if err := os.Remove(stagePath); err != nil {
		t.Fatal(err)
	}
	if _, err := runTransferPowerShell(t.Context(), pwsh, remoteCreateStageScript(stage, size, false)); err != nil {
		t.Fatal(err)
	}
	if _, err := runTransferPowerShell(t.Context(), pwsh, stage.cleanupScript(size, false)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(stagePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("owned unacknowledged stage still exists: %v", err)
	}
	assertTransferContents(t, stage.destination, "original")
}

func assertTransferContents(t *testing.T, path, want string) {
	t.Helper()
	data, err := os.ReadFile(path) // #nosec G304 -- test-owned temporary file
	if err != nil || string(data) != want {
		t.Errorf("file %s = %q, %v, want %q", path, data, err, want)
	}
}

func runTransferPowerShell(ctx context.Context, pwsh, script string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, pwsh, "-NoProfile", "-NonInteractive", "-Command", script) // #nosec G204 -- generated test scripts and disposable files
	output, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("%w: %s", err, output)
	}
	return strings.TrimSpace(string(output)), nil
}

func TestTransferAuditOutcomes(t *testing.T) {
	var logs bytes.Buffer
	const private = "PRIVATE_FIXTURE_PATH"
	c, _ := newTransferTestClient(t, [][]any{{int64(0)}, {int64(0)}, nil, {remoteTransferOK}})
	c.securityLogger = NewSecurityLogger(slog.New(slog.NewJSONHandler(&logs, nil)), "user", "fixture")
	local := filepath.Join(t.TempDir(), private)
	remote := `C:\` + private
	if err := c.FetchFile(t.Context(), remote, local); err != nil {
		t.Fatal(err)
	}
	if err := c.CopyFile(t.Context(), local, remote); err == nil {
		t.Fatal("missing creation acknowledgment did not fail the copy")
	}
	if strings.Contains(logs.String(), private) {
		t.Fatal("transfer log contains a file path")
	}
	dec := json.NewDecoder(&logs)
	for i, want := range []string{OutcomeAttempt, OutcomeSuccess, OutcomeAttempt, OutcomeFailure} {
		var entry struct {
			Event SecurityEvent `json:"event"`
		}
		if err := dec.Decode(&entry); err != nil || entry.Event.Outcome != want {
			t.Fatalf("event %d: outcome=%q want=%q err=%v", i, entry.Event.Outcome, want, err)
		}
	}
	if dec.Decode(new(any)) != io.EOF {
		t.Fatal("unexpected transfer events")
	}
}

func TestParallelTransferWorkersJoin(t *testing.T) {
	cfg := DefaultConfig()
	cfg.AuthType, cfg.Username, cfg.Password = AuthBasic, testUsername, t.Name()
	c, err := New("example.invalid", cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close(t.Context()) }()
	var closed atomic.Int32
	c.backendFactory = func() (powershell.RunspaceBackend, error) {
		return &MockBackend{
			InitFunc: func(_ context.Context, pool *runspace.Pool) error {
				pool.ResumeOpened()
				return nil
			},
			CloseFunc: func(context.Context) error { closed.Add(1); return nil },
		}, nil
	}
	opt := FileTransferOptions{ChunkSize: 4, MaxConcurrency: 3, ChunkTimeout: time.Second}
	ranges := make(chan [2]int64, 3)
	err = c.runTransferRanges(t.Context(), 19, opt, func(ctx context.Context, worker *Client, offset, size int64) error {
		if worker == c || !worker.IsConnected() {
			return errors.New("expected a dedicated connected client")
		}
		ranges <- [2]int64{offset, size}
		return ctx.Err()
	})
	close(ranges)
	if err != nil || closed.Load() != 3 {
		t.Fatalf("closed %d workers, error=%v", closed.Load(), err)
	}
	want := map[int64]int64{0: 8, 8: 8, 16: 3}
	for part := range ranges {
		if want[part[0]] != part[1] {
			t.Fatalf("unexpected range %v", part)
		}
		delete(want, part[0])
	}
	if len(want) != 0 {
		t.Fatalf("missing ranges %v", want)
	}
}

func TestDirectTransferWorkerHandshakes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := DefaultConfig()
		cfg.Transport, cfg.VMID = TransportHvSocket, uuid.NewString()
		cfg.Username, cfg.Password = testUsername, t.Name()
		c, err := New("", cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = c.Close(t.Context()) }()

		var connecting atomic.Int32
		c.backendFactory = func() (powershell.RunspaceBackend, error) {
			return &MockBackend{
				ConnectFunc: func(context.Context) error {
					if connecting.Add(1) != 1 {
						t.Error("overlapping PowerShell Direct handshakes")
					}
					time.Sleep(time.Second) // Virtual time, longer than the former stagger.
					connecting.Add(-1)
					return nil
				},
				InitFunc: func(_ context.Context, pool *runspace.Pool) error {
					pool.ResumeOpened()
					return nil
				},
			}, nil
		}
		// The two data ranges must still be able to run at the same time.
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		both := make(chan struct{})
		opt := FileTransferOptions{ChunkSize: 4, MaxConcurrency: 2, ChunkTimeout: 2 * time.Second}
		err = c.runTransferRanges(ctx, 8, opt, func(ctx context.Context, _ *Client, _, _ int64) error {
			select {
			case both <- struct{}{}:
			case <-both:
			case <-ctx.Done():
				return ctx.Err()
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	})
}
