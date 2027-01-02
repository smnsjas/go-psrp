package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"

	"github.com/smnsjas/go-psrp/wsman"
	"github.com/smnsjas/go-psrpcore/messages"
	"github.com/smnsjas/go-psrpcore/pipeline"
	"github.com/smnsjas/go-psrpcore/runspace"
	"github.com/smnsjas/go-psrpcore/serialization"
)

// StreamResult represents the streaming result of a PowerShell command execution.
// Use Wait() to block until completion or consume channels directly.
type StreamResult struct {
	pipeline *pipeline.Pipeline
	cleanup  func()

	// Output streams - consume these channels to get output as it arrives
	Output      <-chan *messages.Message
	Errors      <-chan *messages.Message
	Warnings    <-chan *messages.Message
	Verbose     <-chan *messages.Message
	Debug       <-chan *messages.Message
	Progress    <-chan *messages.Message
	Information <-chan *messages.Message
}

// Decode decodes one CLIXML record from this stream. Look up the key at
// delivery time because the owning pool can negotiate it during the command.
func (sr *StreamResult) Decode(data []byte) ([]any, error) {
	var provider serialization.EncryptionProvider
	if sr.pipeline != nil {
		provider = sr.pipeline.EncryptionProvider()
	}
	d := serialization.NewDeserializerWithEncryption(provider)
	defer d.Close()
	return d.Deserialize(data)
}

// Wait blocks until the pipeline completes and returns the final error (if any).
// After Wait returns, all channels are closed.
func (sr *StreamResult) Wait() error {
	err := sr.pipeline.Wait()
	sr.cleanup()
	return err
}

// Stop asks the remote host to stop a running pipeline and waits for its
// acknowledgment. Call Wait to finish local cleanup.
func (sr *StreamResult) Stop(ctx context.Context) error {
	return sr.pipeline.Stop(ctx)
}

// Cancel cancels local execution without waiting for a remote acknowledgment.
func (sr *StreamResult) Cancel() {
	sr.pipeline.Cancel()
}

// ExecuteStream runs a PowerShell script asynchronously and returns a StreamResult
// that provides access to output as it is produced.
// The caller is responsible for consuming the output channels and calling Wait().
func (c *Client) ExecuteStream(ctx context.Context, script string) (*StreamResult, error) {
	return c.executeStreamInternal(ctx, script, true)
}

// ExecuteStreamWithInput runs a PowerShell script asynchronously and returns a StreamResult
// that is open for input. The caller MUST call sr.CloseInput() (or sr.pipeline.CloseInput) when done sending input.
func (c *Client) ExecuteStreamWithInput(ctx context.Context, script string) (*StreamResult, error) {
	return c.executeStreamInternal(ctx, script, false)
}

func (c *Client) executeStreamInternal(ctx context.Context, script string, closeInput bool) (*StreamResult, error) {
	c.mu.Lock()
	if c.closed || !c.connectionHealthyLocked() {
		c.mu.Unlock()
		return nil, ErrNotConnected
	}
	sem, session, pool := c.semaphore, c.session, c.psrpPool
	c.operations.Add(1)
	c.mu.Unlock()
	if sem == nil {
		c.operations.Done()
		return nil, errors.New("semaphore not initialized")
	}
	ctx, stop := withSession(ctx, session)
	cancel := func() { stop(); c.operations.Done() }
	if err := sem.Acquire(ctx); err != nil {
		cancel()
		return nil, fmt.Errorf("pool busy: %w", err)
	}
	pl, reader, cleanup, err := c.startPipeline(ctx, script)
	if err != nil {
		sem.Release()
		cancel()
		return nil, err
	}
	var inputErr error
	if closeInput {
		if inputErr = pl.CloseInput(ctx); inputErr != nil {
			pl.Fail(fmt.Errorf("%w: close pipeline input: %w", ErrOutcomeUnknown, inputErr))
			reader = nil
		}
	}
	join := c.receive(ctx, reader, pl, pool)
	sr := c.watchPipeline(ctx, pl, func() {
		stop()
		if cleanup != nil {
			cleanup()
		}
		join()
		sem.Release()
		c.operations.Done()
	})
	if inputErr != nil {
		if terminal := sr.Wait(); terminal != nil {
			return nil, terminal
		}
	}
	return sr, nil
}

func withSession(ctx, session context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(ctx)
	if session == nil {
		return ctx, cancel
	}
	stop := context.AfterFunc(session, cancel)
	if session.Err() != nil {
		cancel()
	}
	return ctx, func() { stop(); cancel() }
}

// receive returns a join function. Cancel the operation before joining so a
// pending WSMan long poll can return even if the pipeline was stopped locally.
func (c *Client) receive(ctx context.Context, reader io.Reader, pl *pipeline.Pipeline, pool *runspace.Pool) func() {
	if reader == nil {
		return func() {}
	}
	var wg sync.WaitGroup
	wg.Go(func() { c.runPipelineReceive(ctx, reader, pl, pool) })
	return wg.Wait
}

// watchPipeline gives cancellation, natural completion and repeated Wait calls
// one cleanup owner. Termination does not rely on callers remembering to Wait.
func (c *Client) watchPipeline(ctx context.Context, pl *pipeline.Pipeline, release func()) *StreamResult {
	stop := context.AfterFunc(ctx, func() { pl.Fail(ctx.Err()) })
	cleanup := sync.OnceFunc(func() { stop(); release() })
	go func() { <-pl.Done(); cleanup() }()
	return &StreamResult{
		pipeline: pl, cleanup: cleanup,
		Output: pl.Output(), Errors: pl.Error(), Warnings: pl.Warning(),
		Verbose: pl.Verbose(), Debug: pl.Debug(), Progress: pl.Progress(), Information: pl.Information(),
	}
}

// SendInput sends data to the pipeline input stream.
func (sr *StreamResult) SendInput(ctx context.Context, data interface{}) error {
	return sr.inputResult(sr.pipeline.SendInput(ctx, data))
}

// SendInputBatch sends multiple input items to the pipeline in a single
// transport operation. Each item becomes a separate pipeline input object,
// and the transport splits the batch to respect envelope limits.
func (sr *StreamResult) SendInputBatch(ctx context.Context, items []interface{}) error {
	return sr.inputResult(sr.pipeline.SendInputBatch(ctx, items))
}

// CloseInput closes the pipeline input stream.
func (sr *StreamResult) CloseInput(ctx context.Context) error {
	return sr.inputResult(sr.pipeline.CloseInput(ctx))
}

func (sr *StreamResult) inputResult(err error) error {
	if err != nil && wsman.IsFault(err) {
		sr.pipeline.Fail(err)
	}
	return err
}
