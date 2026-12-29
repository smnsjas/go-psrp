package main

import (
	"context"
	"errors"
	"fmt"
	"net/http/httptrace"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/smnsjas/go-psrp/client"
	"github.com/smnsjas/go-psrpcore/messages"
)

type inputTiming struct {
	send     time.Duration
	complete time.Duration
	requests int64
}

func makeInputItems(n int) []any {
	items := make([]any, n)
	for i := range items {
		items[i] = fmt.Sprintf("item-%d", i)
	}
	return items
}

func benchmarkInput(ctx context.Context, psrp *client.Client, n int) error {
	items := makeInputItems(n)
	const script = `
$ErrorActionPreference = 'Stop'
[long]$count = 0
foreach ($item in $input) {
    if ($item -cne ('item-' + $count)) { throw 'Unexpected benchmark input' }
    $count++
}
$count`
	for _, batch := range []bool{false, true} {
		outputs := 0
		timing, err := runInputStream(ctx, psrp, script, items, batch, func(value any) error {
			outputs++
			if count, ok := value.(int64); !ok || count != int64(n) || outputs != 1 {
				return fmt.Errorf("benchmark received an invalid count")
			}
			return nil
		})
		if err != nil {
			return err
		}
		if outputs != 1 {
			return fmt.Errorf("benchmark received no result")
		}
		mode := "Single"
		if batch {
			mode = "Batch"
		}
		fmt.Printf("%s: %d items, send %s, complete %s", mode, n, timing.send, timing.complete)
		if !psrp.IsHvSocket() {
			fmt.Printf(", %d HTTP requests written during input", timing.requests)
		}
		fmt.Println(".")
	}
	return nil
}

func runInputStream(ctx context.Context, psrp *client.Client, script string, items []any, batch bool, output func(any) error) (inputTiming, error) {
	var timing inputTiming
	start := time.Now()
	stream, err := psrp.ExecuteStreamWithInput(ctx, script)
	if err != nil {
		return timing, err
	}
	var readers sync.WaitGroup
	for _, channel := range []<-chan *messages.Message{stream.Warnings, stream.Verbose, stream.Debug, stream.Progress, stream.Information} {
		readers.Go(func() {
			for range channel {
			}
		})
	}
	var outputErr, remoteErr error
	readers.Go(func() {
		outputErr = drainInputOutput(stream, output)
	})
	readers.Go(func() {
		for range stream.Errors {
			if remoteErr == nil {
				remoteErr = fmt.Errorf("remote pipeline reported errors")
			}
		}
	})

	// Trace only the input calls. The long-running Receive has a different
	// context and must not inflate the request count.
	var requests atomic.Int64
	ctx = traceInputRequests(ctx, &requests)
	sendStart := time.Now()
	if batch {
		err = stream.SendInputBatch(ctx, items)
	} else {
		for _, item := range items {
			if err = stream.SendInput(ctx, item); err != nil {
				break
			}
		}
	}
	if err == nil {
		err = stream.CloseInput(ctx)
	}
	timing.send = time.Since(sendStart)
	timing.requests = requests.Load()
	if err != nil {
		stream.Cancel()
	}
	waitErr := stream.Wait()
	readers.Wait()
	timing.complete = time.Since(start)
	return timing, errors.Join(err, waitErr, outputErr, remoteErr)
}

// Keep draining after the first failure so the pipeline can finish and release its permit.
func drainInputOutput(stream *client.StreamResult, output func(any) error) error {
	var firstErr error
	for message := range stream.Output {
		if firstErr != nil || message == nil {
			continue
		}
		values, err := stream.Decode(message.Data)
		if err != nil {
			firstErr = err
			continue
		}
		for _, value := range values {
			if firstErr = output(value); firstErr != nil {
				break
			}
		}
	}
	return firstErr
}

func traceInputRequests(ctx context.Context, count *atomic.Int64) context.Context {
	return httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		WroteRequest: func(info httptrace.WroteRequestInfo) {
			if info.Err == nil {
				count.Add(1)
			}
		},
	})
}

func printExecutionError(operation string, err error) {
	// Error records can contain the submitted command, including when nested in a transport error.
	switch {
	case errors.Is(err, client.ErrOutcomeUnknown):
		fmt.Fprintf(os.Stderr, "%s failed. The remote outcome is unknown.\n", operation)
	case errors.Is(err, client.ErrOutputLimit):
		fmt.Fprintf(os.Stderr, "%s exceeded the output limit.\n", operation)
	case errors.Is(err, client.ErrMalformedOutput):
		fmt.Fprintf(os.Stderr, "%s returned malformed output.\n", operation)
	case errors.Is(err, context.Canceled):
		fmt.Fprintf(os.Stderr, "%s canceled.\n", operation)
	case errors.Is(err, context.DeadlineExceeded):
		fmt.Fprintf(os.Stderr, "%s timed out.\n", operation)
	default:
		fmt.Fprintf(os.Stderr, "%s failed.\n", operation)
	}
}
