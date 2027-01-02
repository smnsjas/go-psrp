package client

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/smnsjas/go-psrpcore/serialization"
)

type localTransferStage struct {
	root        *os.Root
	file        *os.File
	name        string
	destination string
}

func createLocalTransferStage(path string, noOverwrite bool) (*localTransferStage, error) {
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, fmt.Errorf("open destination directory: %w", err)
	}
	destination := filepath.Base(path)
	if noOverwrite {
		_, err := root.Lstat(destination)
		if err == nil {
			err = os.ErrExist
		}
		if !errors.Is(err, os.ErrNotExist) {
			_ = root.Close()
			return nil, fmt.Errorf("check destination: %w", err)
		}
	}
	name := ".psrp-transfer-" + rand.Text()
	file, err := root.OpenFile(name, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0600) // #nosec G304 -- random file in destination directory
	if err != nil {
		_ = root.Close()
		return nil, fmt.Errorf("create local staging file: %w", err)
	}
	return &localTransferStage{root: root, file: file, name: name, destination: destination}, nil
}

func (s *localTransferStage) cleanup() {
	_ = s.file.Close()
	if s.name != "" {
		_ = s.root.Remove(s.name)
	}
	_ = s.root.Close()
}

func (s *localTransferStage) publish(ctx context.Context, size int64, noOverwrite bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	info, err := s.file.Stat()
	if err != nil {
		return fmt.Errorf("stat local staging file: %w", err)
	}
	if info.Size() != size {
		return fmt.Errorf("local staging file size mismatch: got %d, want %d", info.Size(), size)
	}
	if err := s.file.Sync(); err != nil {
		return fmt.Errorf("sync local staging file: %w", err)
	}
	if err := s.file.Close(); err != nil {
		return fmt.Errorf("close local staging file: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if noOverwrite {
		if err := s.root.Link(s.name, s.destination); err != nil {
			return fmt.Errorf("publish protected local destination: %w", err)
		}
		return nil
	}
	if err := s.root.Rename(s.name, s.destination); err != nil {
		return fmt.Errorf("publish local destination: %w", err)
	}
	s.name = ""
	return nil
}

type transferRangeFunc func(context.Context, *Client, int64, int64) error

// runTransferRanges assigns contiguous ranges to a bounded number of clients. No
// work or result storage grows with the number of chunks.
func (c *Client) runTransferRanges(ctx context.Context, size int64, opt FileTransferOptions, run transferRangeFunc) error {
	if size == 0 {
		return ctx.Err()
	}
	chunkSize := int64(opt.ChunkSize)
	chunks := (size-1)/chunkSize + 1
	workers := min(int64(opt.MaxConcurrency), chunks)
	if workers == 1 {
		return run(ctx, c, 0, size)
	}

	groupCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	var group sync.WaitGroup
	var firstError sync.Once
	var workerErr error
	recordError := func(err error) {
		firstError.Do(func() {
			workerErr = err
			cancel()
		})
	}
	var connectGate chan struct{}
	if c.IsHvSocket() {
		// The broker and the spawned process use shared service addresses.
		// Finish one handshake before starting the next. File I/O stays parallel.
		connectGate = make(chan struct{}, 1)
	}
	base, extra := chunks/workers, chunks%workers
	for worker := int64(0); worker < workers; worker++ {
		first := worker*base + min(worker, extra)
		next := (worker+1)*base + min(worker+1, extra)
		offset, end := first*chunkSize, size
		if next < chunks {
			end = next * chunkSize
		}
		group.Go(func() {
			if err := c.runTransferWorker(groupCtx, opt, offset, end-offset, run, connectGate); err != nil {
				recordError(fmt.Errorf("transfer worker %d: %w", worker, err))
			}
		})
	}
	group.Wait()
	if workerErr != nil {
		return workerErr
	}
	return ctx.Err()
}

func (c *Client) runTransferWorker(ctx context.Context, opt FileTransferOptions, offset, length int64, run transferRangeFunc, connectGate chan struct{}) error {
	worker, err := c.CreateWorker()
	if err != nil {
		return fmt.Errorf("create client: %w", err)
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if err := worker.Close(cleanup); err != nil {
			c.logWarn("could not close file transfer worker (%T)", err)
		}
	}()
	if connectGate != nil {
		select {
		case connectGate <- struct{}{}:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	connectCtx, cancel := context.WithTimeout(ctx, opt.ChunkTimeout)
	err = worker.Connect(connectCtx)
	cancel()
	if connectGate != nil {
		<-connectGate
	}
	if err != nil {
		return fmt.Errorf("connect client: %w", err)
	}
	return run(ctx, worker, offset, length)
}

func waitTransferDelay(ctx context.Context, delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return ctx.Err()
	case <-ctx.Done():
		return ctx.Err()
	}
}

func transferSize(value any) (int64, error) {
	var size int64
	switch v := value.(type) {
	case int64:
		size = v
	case int32:
		size = int64(v)
	case int:
		size = int64(v)
	case float64:
		if v < 0 || v >= 1<<63 || math.Trunc(v) != v {
			return 0, fmt.Errorf("invalid file size: %v", v)
		}
		size = int64(v)
	case string:
		parsed, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
		if err != nil {
			return 0, fmt.Errorf("invalid file size: %w", err)
		}
		size = parsed
	default:
		return 0, fmt.Errorf("unexpected file size type: %T", value)
	}
	if size < 0 {
		return 0, fmt.Errorf("invalid negative file size: %d", size)
	}
	return size, nil
}

func transferText(value any) (string, error) {
	switch v := value.(type) {
	case string:
		return strings.TrimSpace(v), nil
	case *serialization.PSObject:
		if v != nil {
			return strings.TrimSpace(v.ToString), nil
		}
	}
	return "", fmt.Errorf("unexpected file transfer result type: %T", value)
}

func decodeTransferChunk(value any, length int) ([]byte, error) {
	encoded, err := transferText(value)
	if err != nil {
		return nil, err
	}
	if len(encoded) != base64.StdEncoding.EncodedLen(length) {
		return nil, fmt.Errorf("invalid encoded chunk length: got %d, expected %d", len(encoded), base64.StdEncoding.EncodedLen(length))
	}
	data, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("decode remote chunk: %w", err)
	}
	if len(data) != length {
		return nil, fmt.Errorf("invalid decoded chunk length: got %d, expected %d", len(data), length)
	}
	return data, nil
}

func readTransferChunk(file io.ReaderAt, buf []byte, offset int64) error {
	n, err := file.ReadAt(buf, offset)
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	if n != len(buf) {
		return io.ErrUnexpectedEOF
	}
	return nil
}

func checkTransferSource(file *os.File, before os.FileInfo) error {
	info, err := file.Stat()
	if err != nil {
		return fmt.Errorf("stat local source after transfer: %w", err)
	}
	if info.Size() != before.Size() || !info.ModTime().Equal(before.ModTime()) {
		return fmt.Errorf("local source changed during transfer")
	}
	return nil
}

func hashTransferFile(ctx context.Context, file *os.File, size int64) ([sha256.Size]byte, error) {
	hasher := sha256.New()
	buffer := make([]byte, min(size, 64*1024))
	for offset := int64(0); offset < size; {
		if err := ctx.Err(); err != nil {
			return [sha256.Size]byte{}, err
		}
		chunk := buffer[:min(int64(len(buffer)), size-offset)]
		if err := readTransferChunk(file, chunk, offset); err != nil {
			return [sha256.Size]byte{}, err
		}
		_, _ = hasher.Write(chunk)
		offset += int64(len(chunk))
	}
	var digest [sha256.Size]byte
	hasher.Sum(digest[:0])
	return digest, ctx.Err()
}

func (c *Client) verifyTransferHash(ctx context.Context, opt FileTransferOptions, script string, local [sha256.Size]byte) error {
	value, err := c.runTransferCommand(ctx, opt, script)
	if err != nil {
		return fmt.Errorf("get remote SHA256: %w", err)
	}
	remote, err := transferText(value)
	if err != nil {
		return fmt.Errorf("parse remote SHA256: %w", err)
	}
	var digest [sha256.Size]byte
	if len(remote) != hex.EncodedLen(len(digest)) {
		return fmt.Errorf("invalid remote SHA256 length: %d", len(remote))
	}
	if _, err := hex.Decode(digest[:], []byte(remote)); err != nil {
		return fmt.Errorf("invalid remote SHA256: %w", err)
	}
	if digest != local {
		return fmt.Errorf("SHA256 checksum mismatch")
	}
	return nil
}

const hvTransferFrameSize = 64 * 1024

// tokenBucket paces HvSocket frames across all workers to avoid transport bursts.
type tokenBucket struct {
	mu         sync.Mutex
	rate       float64
	capacity   float64
	tokens     float64
	lastRefill time.Time
}

func newTokenBucket(rate, capacity float64) *tokenBucket {
	return &tokenBucket{rate: rate, capacity: capacity, lastRefill: time.Now()}
}

func (tb *tokenBucket) wait(ctx context.Context, n int) error {
	needed := float64(n)
	for ctx.Err() == nil {
		tb.mu.Lock()
		now := time.Now()
		tb.tokens = min(tb.capacity, tb.tokens+now.Sub(tb.lastRefill).Seconds()*tb.rate)
		tb.lastRefill = now
		if tb.tokens >= needed {
			tb.tokens -= needed
			tb.mu.Unlock()
			return nil
		}
		delay := time.Duration((needed - tb.tokens) / tb.rate * float64(time.Second))
		tb.mu.Unlock()
		if err := waitTransferDelay(ctx, max(time.Millisecond, delay)); err != nil {
			return err
		}
	}
	return ctx.Err()
}
