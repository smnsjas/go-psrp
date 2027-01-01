package client

import (
	"cmp"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/smnsjas/go-psrp/powershell"
	"github.com/smnsjas/go-psrpcore/fragments"
	"github.com/smnsjas/go-psrpcore/messages"
	"github.com/smnsjas/go-psrpcore/pipeline"
	"github.com/smnsjas/go-psrpcore/runspace"
)

var (
	// ErrOutcomeUnknown means the remote operation may have taken effect.
	ErrOutcomeUnknown = errors.New("remote command outcome unknown")
	// ErrMalformedOutput identifies a record that could not be deserialized.
	ErrMalformedOutput = errors.New("invalid PowerShell output")
	// ErrOutputLimit indicates truncation of the collected result.
	ErrOutputLimit = errors.New("PowerShell output exceeds collection limit")
)

const errorStreamName = "error"

// Execute collects all seven streams. An explicit enabled Retry policy permits
// resubmission on a transient failure and must only be used for idempotent work.
// An error may be accompanied by a partial result.
func (c *Client) Execute(ctx context.Context, script string) (result *Result, err error) {
	c.mu.Lock()
	policy, logger := c.config.Retry, c.securityLogger
	c.mu.Unlock()
	attempts := 1
	if policy != nil && policy.Enabled {
		attempts = policy.MaxAttempts
		if attempts < 1 {
			return nil, errors.New("invalid retry attempt limit")
		}
		if policy.MaxDuration > 0 {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, policy.MaxDuration)
			defer cancel()
		}
	}
	if logger != nil {
		logger.LogCommand(SubtypeCommandExecute, OutcomeAttempt, SeverityInfo, nil)
		defer func() { logger.logCommandResult(result, err) }()
	}
	for attempt := 1; attempt <= attempts; attempt++ {
		if ctx.Err() != nil {
			return result, errors.Join(err, ctx.Err())
		}
		previous, previousErr := result, err
		result, err = c.executeOnce(ctx, script)
		// Refusing a retry cannot resolve whether the previous command ran.
		if previousErr != nil && err != nil && !errors.Is(err, ErrOutcomeUnknown) {
			return cmp.Or(result, previous), errors.Join(previousErr, err)
		}
		if attempt == attempts || !isRetryableCommandFailure(err) {
			break
		}
		select {
		case <-ctx.Done():
			return result, errors.Join(err, ctx.Err())
		case <-time.After(calculateRetryBackoff(attempt, policy)):
		}
	}
	return result, err
}

func isRetryableCommandFailure(err error) bool {
	return errors.Is(err, ErrOutcomeUnknown) && isRetryableError(err) &&
		!errors.Is(err, ErrMalformedOutput) && !errors.Is(err, ErrOutputLimit)
}

func (c *Client) executeOnce(ctx context.Context, script string) (result *Result, err error) {
	run := func() error {
		sr, err := c.ExecuteStream(ctx, script)
		if err != nil {
			return err
		}
		result, err = c.collect(sr)
		return err
	}
	if c.circuitBreaker != nil {
		err = c.circuitBreaker.Execute(run)
	} else {
		err = run()
	}
	return result, err
}

// collect drains every channel, even after a bad record, so backpressure on a
// side stream cannot prevent a terminal state from reaching the client.
func (c *Client) collect(sr *StreamResult) (*Result, error) {
	limit := c.config.MaxOutputBytes
	if limit == 0 {
		limit = 64 << 20
	}
	out := &Result{}
	streams := []struct {
		name string
		ch   <-chan *messages.Message
		dest *[]any
	}{
		{"output", sr.Output, &out.Output}, {errorStreamName, sr.Errors, &out.Errors},
		{"warning", sr.Warnings, &out.Warnings}, {"verbose", sr.Verbose, &out.Verbose},
		{"debug", sr.Debug, &out.Debug}, {"progress", sr.Progress, &out.Progress},
		{"information", sr.Information, &out.Information},
	}
	var wg sync.WaitGroup
	var size atomic.Int64
	failures := make([]error, len(streams))
	for i, s := range streams {
		wg.Go(func() {
			for msg := range s.ch {
				if s.name == errorStreamName {
					out.HadErrors = true
				}
				if msg == nil {
					continue
				}
				if size.Add(int64(len(msg.Data))) > limit {
					sr.pipeline.Fail(ErrOutputLimit)
					failures[i] = ErrOutputLimit
					continue
				}
				items, err := sr.Decode(msg.Data)
				if err != nil {
					failures[i] = fmt.Errorf("%w: pipeline %s stream %s", ErrMalformedOutput, sr.pipeline.ID(), s.name)
					continue
				}
				*s.dest = append(*s.dest, items...)
			}
		})
	}
	runErr := sr.Wait()
	wg.Wait()
	err := errors.Join(append(failures, runErr)...)
	out.HadErrors = out.HadErrors || err != nil
	return out, err
}

func (c *Client) configurePipeline(pl *pipeline.Pipeline) {
	if timeout := c.config.PipelineChannelTimeout; timeout > 0 {
		pl.SetChannelTimeout(timeout)
	}
}

func (c *Client) acquireCommand(ctx context.Context) error {
	c.commandGateOnce.Do(func() { c.commandGate = make(chan struct{}, 1) })
	select {
	case c.commandGate <- struct{}{}:
		// The gate and cancellation can become ready together.
		if err := ctx.Err(); err != nil {
			<-c.commandGate
			return err
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// startPipeline owns registration until it returns a successfully invoked pipeline.
func (c *Client) startPipeline(ctx context.Context, script string) (*pipeline.Pipeline, io.Reader, func(), error) {
	c.mu.Lock()
	pool, backend, connected := c.psrpPool, c.backend, c.connected && !c.closed
	c.mu.Unlock()
	if !connected || pool == nil || backend == nil {
		return nil, nil, nil, ErrNotConnected
	}

	if err := c.acquireCommand(ctx); err != nil {
		return nil, nil, nil, err
	}
	defer func() { <-c.commandGate }()
	pl, err := pool.CreatePipelineContext(ctx, script)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("create pipeline: %w", err)
	}
	c.configurePipeline(pl)
	var payload string
	var continuation [][]byte
	t, isWSMan := backend.Transport().(*powershell.WSManTransport)
	if isWSMan {
		parts, err := pool.GetCreatePipelineFragments(pl)
		if err != nil {
			pl.Fail(err)
			return nil, nil, nil, err
		}
		payload = base64.StdEncoding.EncodeToString(parts[0])
		continuation = parts[1:]
	}
	reader, cleanup, err := backend.PreparePipeline(ctx, pl, payload)
	if err == nil && len(continuation) > 0 {
		err = t.SendPipelineDataBatchContext(ctx, pl.ID(), continuation)
	}
	if err == nil {
		err = pl.Invoke(ctx)
	}
	if err != nil {
		c.reportTransportFailure(ctx, pool, err)
		pl.Fail(err)
		if cleanup != nil {
			cleanup()
		}
		return nil, nil, nil, fmt.Errorf("%w: start pipeline: %w", ErrOutcomeUnknown, err)
	}
	return pl, reader, cleanup, nil
}

// Each WSMan command is an independent ordered fragment stream.
func (c *Client) runPipelineReceive(ctx context.Context, reader io.Reader, pl *pipeline.Pipeline, pool *runspace.Pool) {
	assembler := fragments.NewOrderedAssembler(c.config.MaxMessageBytes)
	for {
		if ctx.Err() != nil {
			pl.Fail(ctx.Err())
			return
		}
		if pl.Context().Err() != nil {
			return
		}
		f, err := fragments.Read(reader)
		if err != nil {
			c.reportTransportFailure(ctx, pool, err)
			if ctx.Err() != nil {
				err = ctx.Err()
			} else if errors.Is(err, io.EOF) {
				err = io.ErrUnexpectedEOF
			}
			pl.Fail(fmt.Errorf("%w: receive pipeline %s: %w", ErrOutcomeUnknown, pl.ID(), err))
			return
		}
		complete, data, err := assembler.Add(f)
		f.Release()
		if err != nil {
			pl.Fail(fmt.Errorf("assemble PSRP message: %w", err))
			return
		}
		if !complete {
			continue
		}
		if err := dispatchPipelineMessage(pl, pool, data); err != nil {
			pl.Fail(err)
			return
		}
	}
}

func dispatchPipelineMessage(pl *pipeline.Pipeline, pool *runspace.Pool, data []byte) error {
	msg, err := messages.Decode(data)
	if err != nil {
		return fmt.Errorf("decode PSRP message: %w", err)
	}
	if msg.Destination != messages.DestinationClient || msg.PipelineID != pl.ID() || (msg.RunspaceID != uuid.Nil && pool != nil && msg.RunspaceID != pool.ID()) {
		return fmt.Errorf("unexpected PSRP destination for pipeline %s", pl.ID())
	}
	if err := pl.HandleMessage(msg); err != nil {
		return fmt.Errorf("handle PSRP message: %w", err)
	}
	return nil
}

// A broken connection can leave a WSMan pool nominally Opened. Report only
// transport failures to its manager, never command errors or caller timeouts.
func (c *Client) reportTransportFailure(ctx context.Context, pool *runspace.Pool, err error) {
	var network *net.OpError
	if ctx.Err() != nil || !errors.As(err, &network) {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.psrpPool == pool && c.connected && !c.closed && c.reconnectMgr != nil {
		c.needsRepair = true
	}
}
