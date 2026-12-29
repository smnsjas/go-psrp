package client

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"os"
	"sync"
	"time"

	"github.com/smnsjas/go-psrpcore/messages"
)

func remoteTransferScript(path, body string) string {
	path64 := base64.StdEncoding.EncodeToString([]byte(path))
	return fmt.Sprintf(`
$ErrorActionPreference = 'Stop'
$path = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('%s'))
%s
`, path64, body)
}

type remoteTransferStage struct {
	destination string
	name        string
	owner       string
}

func (s remoteTransferStage) checkSize(size int64) error {
	if size < 0 || size > math.MaxInt64-int64(len(s.owner)) {
		return fmt.Errorf("file size exceeds remote staging capacity")
	}
	return nil
}

func (s remoteTransferStage) script(body string) string {
	return remoteTransferScript(s.destination, fmt.Sprintf(`
$path = [IO.Path]::GetFullPath($path)
$stage = [IO.Path]::Combine([IO.Path]::GetDirectoryName($path), '%s')
%s
`, s.name, body))
}

const remoteTransferOK = "PSRP_FILE_TRANSFER_OK"

// runTransferCommand checks both the pipeline status and the single result
// required by the transfer protocol. In particular, stage creation and publication
// must not be replayed if the connection drops after an operation has committed.
func (c *Client) runTransferCommand(ctx context.Context, opt FileTransferOptions, script string) (any, error) {
	ctx, cancel := context.WithTimeout(ctx, opt.ChunkTimeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	result, err := c.executeOnce(ctx, script)
	if err != nil {
		return nil, err
	}
	if result == nil {
		return nil, fmt.Errorf("missing remote transfer result")
	}
	if result.HadErrors || len(result.Errors) != 0 {
		return nil, fmt.Errorf("remote transfer command failed")
	}
	if len(result.Output) != 1 {
		return nil, fmt.Errorf("expected one remote transfer result, got %d", len(result.Output))
	}
	return result.Output[0], nil
}

func (c *Client) expectTransferOK(ctx context.Context, opt FileTransferOptions, script string) error {
	value, err := c.runTransferCommand(ctx, opt, script)
	if err != nil {
		return err
	}
	if value != remoteTransferOK {
		return fmt.Errorf("missing remote transfer acknowledgement")
	}
	return nil
}

func remoteCreateStageScript(stage remoteTransferStage, size int64, noOverwrite bool) string {
	var check string
	if noOverwrite {
		check = `
if ([IO.File]::Exists($path) -or [IO.Directory]::Exists($path)) {
    throw [IO.IOException]::new('Remote destination already exists')
}`
	}
	return stage.script(check + fmt.Sprintf(`
if ([IO.Path]::DirectorySeparatorChar -eq '\') {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        $acl = [Security.AccessControl.FileSecurity]::new()
        $acl.SetAccessRuleProtection($true, $false)
        $rights = [Security.AccessControl.FileSystemRights]::FullControl
        $rule = [Security.AccessControl.FileSystemAccessRule]::new($identity.User, $rights, 'Allow')
        $acl.AddAccessRule($rule)
        if ($PSVersionTable.PSEdition -eq 'Desktop') {
            $stream = [IO.FileStream]::new($stage, 'CreateNew', $rights, 'None', 4096, 'None', $acl)
        } else {
            $stream = [IO.FileSystemAclExtensions]::Create([IO.FileInfo]::new($stage), 'CreateNew', $rights, 'None', 4096, 'None', $acl)
        }
    } finally {
        $identity.Dispose()
    }
} else {
    $options = [IO.FileStreamOptions]::new()
    $options.Mode = 'CreateNew'
    $options.Access = 'Write'
    $options.UnixCreateMode = 'UserRead, UserWrite'
    $stream = [IO.FileStream]::new($stage, $options)
}
try {
    try {
        $proof = [Text.Encoding]::ASCII.GetBytes('%s')
        $stream.Position = %d
        $stream.Write($proof, 0, $proof.Length)
        $stream.Flush()
    } finally {
        $stream.Dispose()
    }
} catch {
    [IO.File]::Delete($stage)
    throw
}
'%s'
`, stage.owner, size, remoteTransferOK))
}

func (c *Client) createRemoteTransferStage(ctx context.Context, opt FileTransferOptions, stage remoteTransferStage, size int64) error {
	if err := c.expectTransferOK(ctx, opt, remoteCreateStageScript(stage, size, opt.NoOverwrite)); err != nil {
		return fmt.Errorf("create remote staging file: %w", err)
	}
	return nil
}

// The ownership trailer is written through the exclusively created handle and
// stays outside all worker ranges. A lost response to CreateNew alone conveys
// no ownership, since the name may have collided with an existing file.
func (s remoteTransferStage) ownershipCheck(size int64) string {
	return fmt.Sprintf(`
function Test-TransferStageOwner([IO.FileStream] $stream) {
    $proof = '%s'
    if ($stream.Length -ne (%d + $proof.Length)) { return $false }
    $stream.Position = %d
    $buffer = [byte[]]::new($proof.Length)
    $offset = 0
    while ($offset -lt $buffer.Length) {
        $n = $stream.Read($buffer, $offset, $buffer.Length - $offset)
        if ($n -eq 0) { return $false }
        $offset += $n
    }
    return [string]::Equals([Text.Encoding]::ASCII.GetString($buffer), $proof, [StringComparison]::Ordinal)
}
`, s.owner, size, size)
}

func (s remoteTransferStage) cleanupScript(size int64, acknowledged bool) string {
	if acknowledged {
		return s.script("[IO.File]::Delete($stage)\n'" + remoteTransferOK + "'")
	}
	return s.script(s.ownershipCheck(size) + fmt.Sprintf(`
if ([IO.File]::Exists($stage) -and ([IO.File]::GetAttributes($stage) -band [IO.FileAttributes]::ReparsePoint) -eq 0) {
    $stream = [IO.File]::Open($stage, 'Open', 'Read', 'Read')
    try {
        $owned = Test-TransferStageOwner $stream
    } finally {
        $stream.Dispose()
    }
    if ($owned) { [IO.File]::Delete($stage) }
}
'%s'
`, remoteTransferOK))
}

func (c *Client) removeRemoteTransferStage(ctx context.Context, stage remoteTransferStage, size int64, acknowledged bool) {
	if err := c.expectTransferOK(context.WithoutCancel(ctx), FileTransferOptions{ChunkTimeout: 5 * time.Second}, stage.cleanupScript(size, acknowledged)); err != nil {
		c.logWarn("could not clean up the remote staging file")
	}
}

func (s remoteTransferStage) trimOwner(size int64) string {
	return s.ownershipCheck(size) + fmt.Sprintf(`
$stream = [IO.File]::Open($stage, 'Open', 'ReadWrite', 'None')
try {
    if (-not (Test-TransferStageOwner $stream)) { throw [IO.IOException]::new('Invalid remote staging file') }
    $stream.SetLength(%d)
} finally {
    $stream.Dispose()
}
`, size)
}

func (s remoteTransferStage) hashScript(size int64) string {
	return s.script(s.trimOwner(size) + transferHashScript("$stage"))
}

func remotePublishStageScript(stage remoteTransferStage, size int64, verified, noOverwrite bool) string {
	move := "[IO.File]::Move($stage, $path)"
	if !noOverwrite {
		move = `
if ($PSVersionTable.PSEdition -ne 'Desktop') {
    [IO.File]::Move($stage, $path, $true)
} else {
    try {
        [IO.File]::Move($stage, $path)
    } catch [IO.IOException] {
        if (-not [IO.File]::Exists($path)) { throw }
        [IO.File]::Replace($stage, $path, [NullString]::Value)
    }
}`
	}
	var trim string
	if !verified {
		trim = stage.trimOwner(size)
	}
	return stage.script(trim + fmt.Sprintf(`
$file = [IO.FileInfo]::new($stage)
if ($file.Length -ne %d) { throw [IO.IOException]::new('Remote staging file size mismatch') }
%s
'%s'
`, size, move, remoteTransferOK))
}

func (c *Client) publishRemoteTransferStage(ctx context.Context, opt FileTransferOptions, stage remoteTransferStage, size int64) error {
	if err := c.expectTransferOK(ctx, opt, remotePublishStageScript(stage, size, opt.VerifyChecksum, opt.NoOverwrite)); err != nil {
		return fmt.Errorf("publish remote destination: %w", err)
	}
	return nil
}

func transferHashScript(pathVariable string) string {
	return "(Get-FileHash -Algorithm SHA256 -LiteralPath " + pathVariable + ").Hash"
}

func (c *Client) remoteTransferSize(ctx context.Context, opt FileTransferOptions, path string) (int64, error) {
	script := remoteTransferScript(path, `
$file = Get-Item -LiteralPath $path
if ($file -isnot [IO.FileInfo]) { throw [IO.IOException]::new('Remote source is not a file') }
[long]$file.Length
`)
	value, err := c.runTransferCommand(ctx, opt, script)
	if err != nil {
		return 0, fmt.Errorf("get remote file size: %w", err)
	}
	size, err := transferSize(value)
	if err != nil {
		return 0, fmt.Errorf("parse remote file size: %w", err)
	}
	return size, nil
}

func remoteReadChunkScript(path string, size, offset int64, length int) string {
	return remoteTransferScript(path, fmt.Sprintf(`
$stream = [IO.File]::OpenRead($path)
try {
    if ($stream.Length -ne %d) { throw [IO.IOException]::new('Remote source size changed') }
    $stream.Position = %d
    $buffer = [byte[]]::new(%d)
    $read = 0
    while ($read -lt $buffer.Length) {
        $n = $stream.Read($buffer, $read, $buffer.Length - $read)
        if ($n -eq 0) { throw [IO.EndOfStreamException]::new('Incomplete remote file chunk') }
        $read += $n
    }
    [Convert]::ToBase64String($buffer)
} finally {
    $stream.Dispose()
}
`, size, offset, length))
}

func (c *Client) downloadTransferRange(ctx context.Context, file *os.File, path string, opt FileTransferOptions, size, offset, length int64, progress *transferProgress) error {
	end := offset + length
	for offset < end {
		chunkSize := int(min(int64(opt.ChunkSize), end-offset))
		value, err := c.runTransferCommand(ctx, opt, remoteReadChunkScript(path, size, offset, chunkSize))
		if err != nil {
			return fmt.Errorf("download chunk at offset %d: %w", offset, err)
		}
		data, err := decodeTransferChunk(value, chunkSize)
		if err != nil {
			return fmt.Errorf("download chunk at offset %d: %w", offset, err)
		}
		if _, err := file.WriteAt(data, offset); err != nil {
			return fmt.Errorf("write local chunk at offset %d: %w", offset, err)
		}
		progress.update(int64(chunkSize))
		offset += int64(chunkSize)
	}
	return nil
}

func remoteWriteRangeScript(stage remoteTransferStage, offset, length int64) string {
	return stage.script(fmt.Sprintf(`
$stream = [IO.File]::Open($stage, 'Open', 'Write', 'ReadWrite')
[long]$written = 0
try {
    $stream.Position = %d
    $input | ForEach-Object {
        if ($_ -isnot [byte[]] -or $_.Length -gt (%d - $written)) {
            throw [IO.IOException]::new('Invalid upload chunk')
        }
        $stream.Write($_, 0, $_.Length)
        $written += $_.Length
    }
    if ($written -ne %d) { throw [IO.EndOfStreamException]::new('Incomplete upload range') }
} finally {
    $stream.Dispose()
}
$written
`, offset, length, length))
}

func (c *Client) uploadTransferRange(ctx context.Context, file *os.File, stage remoteTransferStage, opt FileTransferOptions, offset, length int64, limiter *tokenBucket, progress *transferProgress) error {
	streamCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	startTimer := time.AfterFunc(opt.ChunkTimeout, cancel)
	stream, err := c.ExecuteStreamWithInput(streamCtx, remoteWriteRangeScript(stage, offset, length))
	startedInTime := startTimer.Stop()
	if err != nil {
		if !startedInTime && ctx.Err() == nil {
			return fmt.Errorf("start upload stream: %w", context.DeadlineExceeded)
		}
		return fmt.Errorf("start upload stream: %w", err)
	}
	result := collectUploadStream(stream)
	if !startedInTime {
		stream.Cancel()
		_ = stream.Wait()
		<-result
		return fmt.Errorf("start upload stream: %w", context.DeadlineExceeded)
	}
	sendErr := sendTransferRange(streamCtx, stream, file, opt, offset, length, limiter, progress)
	if sendErr != nil {
		stream.Cancel()
	}
	finishTimer := time.AfterFunc(opt.ChunkTimeout, cancel)
	waitErr := stream.Wait()
	finishedInTime := finishTimer.Stop()
	response := <-result
	if sendErr != nil {
		return errors.Join(sendErr, response.err, waitErr)
	}
	if !finishedInTime && ctx.Err() == nil && waitErr != nil {
		return fmt.Errorf("finish upload stream: %w", context.DeadlineExceeded)
	}
	if err := errors.Join(response.err, waitErr); err != nil {
		return fmt.Errorf("upload stream: %w", err)
	}
	if !response.present || response.written != length {
		return fmt.Errorf("remote acknowledged %d bytes, want %d", response.written, length)
	}
	return nil
}

func sendTransferRange(ctx context.Context, stream *StreamResult, file *os.File, opt FileTransferOptions, offset, length int64, limiter *tokenBucket, progress *transferProgress) error {
	buffer := make([]byte, min(int64(opt.ChunkSize), length))
	end := offset + length
	for offset < end {
		chunk := buffer[:min(int64(len(buffer)), end-offset)]
		chunkCtx, cancel := context.WithTimeout(ctx, opt.ChunkTimeout)
		err := sendTransferChunk(chunkCtx, stream, file, chunk, offset, limiter, progress)
		cancel()
		if err != nil {
			return fmt.Errorf("upload chunk at offset %d: %w", offset, err)
		}
		offset += int64(len(chunk))
	}
	closeCtx, cancel := context.WithTimeout(ctx, opt.ChunkTimeout)
	defer cancel()
	if err := stream.CloseInput(closeCtx); err != nil {
		return fmt.Errorf("close upload input: %w", err)
	}
	return nil
}

func sendTransferChunk(ctx context.Context, stream *StreamResult, file *os.File, chunk []byte, offset int64, limiter *tokenBucket, progress *transferProgress) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := readTransferChunk(file, chunk, offset); err != nil {
		return err
	}
	for len(chunk) != 0 {
		length := len(chunk)
		if limiter != nil {
			length = min(length, hvTransferFrameSize)
			if err := limiter.wait(ctx, length); err != nil {
				return err
			}
		}
		if err := stream.SendInput(ctx, chunk[:length]); err != nil {
			return err
		}
		progress.update(int64(length))
		chunk = chunk[length:]
	}
	return ctx.Err()
}

type uploadStreamResult struct {
	written int64
	present bool
	err     error
}

func collectUploadStream(stream *StreamResult) <-chan uploadStreamResult {
	done := make(chan uploadStreamResult, 1)
	go func() {
		var group sync.WaitGroup
		for _, ch := range []<-chan *messages.Message{stream.Warnings, stream.Verbose, stream.Debug, stream.Progress, stream.Information} {
			group.Go(func() {
				for range ch {
				}
			})
		}
		var remoteErr error
		group.Go(func() {
			for range stream.Errors {
				if remoteErr == nil {
					remoteErr = errors.New("remote upload reported an error")
				}
			}
		})
		var result uploadStreamResult
		for msg := range stream.Output {
			if result.err != nil || msg == nil {
				continue
			}
			values, err := stream.Decode(msg.Data)
			if err != nil || len(values) != 1 || result.present {
				result.err = fmt.Errorf("invalid remote upload byte count")
				continue
			}
			result.written, result.err = transferSize(values[0])
			result.present = result.err == nil
		}
		group.Wait()
		result.err = errors.Join(result.err, remoteErr)
		done <- result
	}()
	return done
}
