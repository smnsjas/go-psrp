package client

import (
	"context"
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// FileTransferOptions configures file transfer behavior.
type FileTransferOptions struct {
	// ChunkSize specifies the size of each file chunk in bytes.
	// Default: 256KB (262144 bytes).
	ChunkSize int

	// MaxConcurrency limits the number of parallel chunk uploads/downloads.
	// Upload defaults to 4 on WSMan and 2 on HvSocket; download defaults to 1.
	MaxConcurrency int

	// UseCompression requests gzip compression for file chunks.
	// Compression is currently unsupported.
	UseCompression bool

	// ProgressCallback receives transfer progress updates.
	// Called with (bytesTransferred, totalBytes).
	ProgressCallback func(bytesTransferred, totalBytes int64)

	// VerifyChecksum enables SHA256 checksum verification after transfer.
	// Default: false.
	VerifyChecksum bool

	// Timeout limits the entire transfer in seconds when positive.
	// Prefer a context deadline for the entire transfer, or ChunkTimeout for each chunk.
	Timeout int

	// ChunkTimeout is the timeout for each individual chunk operation.
	// Default: 60 seconds. If a single chunk takes longer than this, the
	// transfer fails. There is no overall transfer timeout - as long as
	// chunks keep completing within ChunkTimeout, the transfer continues.
	ChunkTimeout time.Duration

	// MaxFileSize limits the total file size in bytes to prevent resource exhaustion.
	// Default: 1GB (can be disabled by setting to -1).
	MaxFileSize int64

	// NoOverwrite prevents overwriting an existing destination file.
	// If true, the transfer fails if the file exists.
	NoOverwrite bool
}

// FileTransferOption is a functional option for configuring file transfers.
type FileTransferOption func(*FileTransferOptions)

// WithChunkSize sets the chunk size for file transfer.
func WithChunkSize(size int) FileTransferOption {
	return func(o *FileTransferOptions) { o.ChunkSize = size }
}

// WithMaxConcurrency sets the maximum number of concurrent chunk transfers.
func WithMaxConcurrency(n int) FileTransferOption {
	return func(o *FileTransferOptions) { o.MaxConcurrency = n }
}

// WithCompression enables or disables compression.
func WithCompression(enabled bool) FileTransferOption {
	return func(o *FileTransferOptions) { o.UseCompression = enabled }
}

// WithProgressCallback sets a progress callback function.
func WithProgressCallback(cb func(int64, int64)) FileTransferOption {
	return func(o *FileTransferOptions) { o.ProgressCallback = cb }
}

// WithChecksumVerification enables or disables checksum verification.
func WithChecksumVerification(enabled bool) FileTransferOption {
	return func(o *FileTransferOptions) { o.VerifyChecksum = enabled }
}

// WithTimeout sets a custom timeout.
func WithTimeout(seconds int) FileTransferOption {
	return func(o *FileTransferOptions) { o.Timeout = seconds }
}

// WithMaxFileSize sets the maximum allowed file size in bytes.
// Set to -1 to disable the limit (use with caution).
func WithMaxFileSize(bytes int64) FileTransferOption {
	return func(o *FileTransferOptions) { o.MaxFileSize = bytes }
}

// WithChunkTimeout sets the timeout for each individual chunk operation.
// Default: 60 seconds. As long as chunks complete within this timeout,
// the transfer will continue indefinitely.
func WithChunkTimeout(d time.Duration) FileTransferOption {
	return func(o *FileTransferOptions) { o.ChunkTimeout = d }
}

// WithNoOverwrite sets whether to fail if the destination file exists.
func WithNoOverwrite(noOverwrite bool) FileTransferOption {
	return func(o *FileTransferOptions) { o.NoOverwrite = noOverwrite }
}

// DefaultFileTransferOptions returns sensible defaults for WSMan transport.
// For HvSocket, use DefaultFileTransferOptionsForTransport(TransportHvSocket).
func DefaultFileTransferOptions() FileTransferOptions {
	return FileTransferOptions{
		ChunkSize:      256 * 1024, // 256KB safe for 500KB envelope (341KB after Base64)
		MaxConcurrency: 4,
		UseCompression: false,
		VerifyChecksum: false,
		ChunkTimeout:   60 * time.Second, // Per-chunk timeout (no overall timeout)
	}
}

// DefaultFileTransferOptionsForTransport returns optimal defaults based on transport type.
// WSMan: 256KB chunks (limited by MaxEnvelopeSizeKb, conservative to avoid edge cases)
// HvSocket: 1MB chunks (no envelope limit)
func DefaultFileTransferOptionsForTransport(transport TransportType) FileTransferOptions {
	opts := DefaultFileTransferOptions()

	switch transport {
	case TransportHvSocket:
		// HvSocket has no SOAP envelope limit - use larger chunks
		opts.ChunkSize = 1024 * 1024 // 1MB
		opts.MaxConcurrency = 2
	case TransportWSMan:
		// WSMan limited by MaxEnvelopeSizeKb (default 500KB)
		// 256KB raw = ~341KB Base64, leaving room for SOAP/script overhead
		opts.ChunkSize = 256 * 1024 // 256KB (conservative)
	}

	return opts
}

// transferProgress tracks progress for a file transfer operation.
type transferProgress struct {
	mu               sync.Mutex
	bytesTransferred int64
	totalBytes       int64
	progressCallback func(int64, int64)
}

// update increments the bytes transferred and calls the progress callback.
func (p *transferProgress) update(bytes int64) {
	if p == nil || p.progressCallback == nil {
		return
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	p.bytesTransferred += bytes
	p.progressCallback(p.bytesTransferred, p.totalBytes)
}

const parentDirectory = ".."

// validatePaths checks the local and remote paths before a transfer.
func validatePaths(localPath, remotePath string) error {
	// Validate local path
	if localPath == "" {
		return fmt.Errorf("local path cannot be empty")
	}

	// Check for directory traversal attempts in local path
	cleanLocal := filepath.Clean(localPath)
	if strings.Contains(localPath, parentDirectory) && cleanLocal != localPath {
		return fmt.Errorf("local path contains invalid traversal: %s", localPath)
	}

	// Validate remote path
	if remotePath == "" {
		return fmt.Errorf("remote path cannot be empty")
	}

	// Basic validation for Windows paths on remote
	// Allow UNC paths (\\server\share) and drive letters (C:\)
	if !isAbsoluteRemotePath(remotePath) {
		return fmt.Errorf("remote path must be absolute (e.g., C:\\path or \\\\server\\share): %s", remotePath)
	}

	// Windows accepts either slash, including a mixture in the same path.
	if strings.Contains(remotePath, parentDirectory) {
		for part := range strings.SplitSeq(strings.ReplaceAll(remotePath, "/", "\\"), "\\") {
			if part == parentDirectory {
				return fmt.Errorf("remote path contains invalid traversal: %s", remotePath)
			}
		}
	}

	return nil
}

func isAbsoluteRemotePath(path string) bool {
	if strings.IndexByte(path, 0) >= 0 {
		return false
	}
	if strings.HasPrefix(path, `\\`) {
		// Require a UNC server and share. Device namespaces are not file destinations.
		parts := strings.SplitN(path[2:], `\`, 3)
		return len(parts) == 3 && parts[0] != "" && parts[0] != "." && parts[0] != "?" && parts[1] != "" && parts[2] != "" && !strings.Contains(path, ":")
	}
	if len(path) < 4 || path[1] != ':' || (path[2] != '\\' && path[2] != '/') || strings.Contains(path[2:], ":") {
		return false
	}
	drive := path[0] | 0x20
	return drive >= 'a' && drive <= 'z'
}

// FileTransferResult describes a successfully published transfer.
type FileTransferResult struct {
	BytesTransferred int64
	Verified         bool
}

func (c *Client) resolveTransferOptions(options []FileTransferOption, download bool) (FileTransferOptions, error) {
	opt := DefaultFileTransferOptionsForTransport(c.config.Transport)
	maxChunk, maxWorkers := 256*1024, 16
	if c.IsHvSocket() {
		maxChunk, maxWorkers = 1024*1024, 2
	}
	if download {
		opt.MaxConcurrency = 1
	}
	for _, apply := range options {
		if apply == nil {
			return opt, fmt.Errorf("file transfer option must not be nil")
		}
		apply(&opt)
	}
	if err := opt.validate(maxChunk, maxWorkers); err != nil {
		return opt, err
	}
	if opt.ChunkTimeout == 0 {
		opt.ChunkTimeout = 60 * time.Second
	}
	if opt.MaxFileSize == 0 {
		opt.MaxFileSize = 1024 * 1024 * 1024
	}
	return opt, nil
}

func (opt FileTransferOptions) validate(maxChunk, maxWorkers int) error {
	switch {
	case opt.ChunkSize < 1 || opt.ChunkSize > maxChunk:
		return fmt.Errorf("chunk size must be between 1 and %d bytes", maxChunk)
	case opt.MaxConcurrency < 1 || opt.MaxConcurrency > maxWorkers:
		return fmt.Errorf("transfer concurrency must be between 1 and %d", maxWorkers)
	case opt.ChunkTimeout < 0:
		return fmt.Errorf("chunk timeout must be nonnegative")
	case opt.Timeout < 0 || uint64(opt.Timeout) > uint64((1<<63-1)/time.Second):
		return fmt.Errorf("transfer timeout is out of range")
	case opt.MaxFileSize < -1:
		return fmt.Errorf("maximum file size must be nonnegative or -1")
	case opt.UseCompression:
		return fmt.Errorf("file transfer compression is unsupported")
	}
	return nil
}

func (opt FileTransferOptions) checkSize(size int64) error {
	if opt.MaxFileSize > 0 && size > opt.MaxFileSize {
		return fmt.Errorf("file too large: %d bytes (maximum: %d)", size, opt.MaxFileSize)
	}
	return nil
}

func (opt FileTransferOptions) transferContext(ctx context.Context) (context.Context, context.CancelFunc) {
	if opt.Timeout > 0 {
		return context.WithTimeout(ctx, time.Duration(opt.Timeout)*time.Second)
	}
	return context.WithCancel(ctx)
}

// CopyFile uploads a local file to the remote host.
func (c *Client) CopyFile(ctx context.Context, localPath, remotePath string, opts ...FileTransferOption) error {
	_, err := c.CopyFileWithResult(ctx, localPath, remotePath, opts...)
	return err
}

// CopyFileWithResult uploads a local file and reports its size and checksum verification status.
func (c *Client) CopyFileWithResult(ctx context.Context, localPath, remotePath string, opts ...FileTransferOption) (result FileTransferResult, err error) {
	opt, err := c.resolveTransferOptions(opts, false)
	if err != nil {
		return FileTransferResult{}, err
	}
	if err := validatePaths(localPath, remotePath); err != nil {
		return FileTransferResult{}, err
	}
	ctx, cancel := opt.transferContext(ctx)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return FileTransferResult{}, err
	}
	file, stat, err := openRegularTransferSource(localPath)
	if err != nil {
		return FileTransferResult{}, err
	}
	defer func() {
		if file != nil {
			_ = file.Close()
		}
	}()
	size := stat.Size()
	if err := opt.checkSize(size); err != nil {
		return FileTransferResult{}, err
	}
	progress := &transferProgress{totalBytes: size, progressCallback: opt.ProgressCallback}
	finish := c.startTransferAudit(transferOperationCopy)
	defer func() { finish(result, err) }()

	stage := remoteTransferStage{destination: remotePath, name: ".psrp-transfer-" + rand.Text(), owner: rand.Text()}
	if err := stage.checkSize(size); err != nil {
		return FileTransferResult{}, err
	}
	creationAcknowledged := false
	published := false
	defer func() {
		if !published {
			c.removeRemoteTransferStage(ctx, stage, size, creationAcknowledged)
		}
	}()
	if err := c.createRemoteTransferStage(ctx, opt, stage, size); err != nil {
		return FileTransferResult{}, err
	}
	creationAcknowledged = true

	if err := c.uploadTransferContents(ctx, opt, file, stage, size, progress); err != nil {
		return FileTransferResult{}, err
	}
	if err := checkTransferSource(file, stat); err != nil {
		return FileTransferResult{}, err
	}
	if err := file.Close(); err != nil {
		return FileTransferResult{}, fmt.Errorf("close local source: %w", err)
	}
	file = nil // Closed before publication.
	if err := c.publishRemoteTransferStage(ctx, opt, stage, size); err != nil {
		return FileTransferResult{}, err
	}
	published = true
	if size == 0 {
		progress.update(0)
	}
	return FileTransferResult{BytesTransferred: size, Verified: opt.VerifyChecksum}, nil
}

func openRegularTransferSource(path string) (*os.File, os.FileInfo, error) {
	file, err := os.Open(path) // #nosec G304 -- local source selected by the caller
	if err != nil {
		return nil, nil, fmt.Errorf("open local source: %w", err)
	}
	stat, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, nil, fmt.Errorf("stat local source: %w", err)
	}
	if !stat.Mode().IsRegular() {
		_ = file.Close()
		return nil, nil, fmt.Errorf("source is not a regular file (mode: %s)", stat.Mode())
	}
	return file, stat, nil
}

func (c *Client) uploadTransferContents(ctx context.Context, opt FileTransferOptions, file *os.File, stage remoteTransferStage, size int64, progress *transferProgress) error {
	var limiter *tokenBucket
	if c.IsHvSocket() {
		limiter = newTokenBucket(4*1024*1024, hvTransferFrameSize)
	}
	if err := c.runTransferRanges(ctx, size, opt, func(ctx context.Context, worker *Client, offset, length int64) error {
		return worker.uploadTransferRange(ctx, file, stage, opt, offset, length, limiter, progress)
	}); err != nil {
		return err
	}
	if !opt.VerifyChecksum {
		return nil
	}
	digest, err := hashTransferFile(ctx, file, size)
	if err != nil {
		return fmt.Errorf("hash local source: %w", err)
	}
	return c.verifyTransferHash(ctx, opt, stage.hashScript(size), digest)
}

// FetchFile downloads a remote file to the local host.
func (c *Client) FetchFile(ctx context.Context, remotePath, localPath string, opts ...FileTransferOption) error {
	_, err := c.FetchFileWithResult(ctx, remotePath, localPath, opts...)
	return err
}

// FetchFileWithResult downloads a remote file and reports its size and checksum verification status.
func (c *Client) FetchFileWithResult(ctx context.Context, remotePath, localPath string, opts ...FileTransferOption) (result FileTransferResult, err error) {
	opt, err := c.resolveTransferOptions(opts, true)
	if err != nil {
		return FileTransferResult{}, err
	}
	if err := validatePaths(localPath, remotePath); err != nil {
		return FileTransferResult{}, err
	}
	ctx, cancel := opt.transferContext(ctx)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return FileTransferResult{}, err
	}
	finish := c.startTransferAudit(transferOperationFetch)
	defer func() { finish(result, err) }()
	size, err := c.remoteTransferSize(ctx, opt, remotePath)
	if err != nil {
		return FileTransferResult{}, err
	}
	if err := opt.checkSize(size); err != nil {
		return FileTransferResult{}, err
	}
	progress := &transferProgress{totalBytes: size, progressCallback: opt.ProgressCallback}
	stage, err := createLocalTransferStage(localPath, opt.NoOverwrite)
	if err != nil {
		return FileTransferResult{}, err
	}
	defer stage.cleanup()
	if err := c.runTransferRanges(ctx, size, opt, func(ctx context.Context, worker *Client, offset, length int64) error {
		return worker.downloadTransferRange(ctx, stage.file, remotePath, opt, size, offset, length, progress)
	}); err != nil {
		return FileTransferResult{}, err
	}
	if opt.VerifyChecksum {
		digest, err := hashTransferFile(ctx, stage.file, size)
		if err != nil {
			return FileTransferResult{}, fmt.Errorf("hash local staging file: %w", err)
		}
		if err := c.verifyTransferHash(ctx, opt, remoteTransferScript(remotePath, transferHashScript("$path")), digest); err != nil {
			return FileTransferResult{}, err
		}
	}
	finalSize, err := c.remoteTransferSize(ctx, opt, remotePath)
	if err != nil {
		return FileTransferResult{}, err
	}
	if finalSize != size {
		return FileTransferResult{}, fmt.Errorf("remote source size changed during transfer: was %d, now %d", size, finalSize)
	}
	if err := stage.publish(ctx, size, opt.NoOverwrite); err != nil {
		return FileTransferResult{}, err
	}
	if size == 0 {
		progress.update(0)
	}
	return FileTransferResult{BytesTransferred: size, Verified: opt.VerifyChecksum}, nil
}
