package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/smnsjas/go-psrp/client"
)

// Transfers and subscriptions manage their own timeouts after setup.
func (o *options) executeOperation(ctx, processCtx context.Context, psrp *client.Client) int {
	switch {
	case o.recoverCommandID != "":
		return recoverPipeline(ctx, psrp, o.recoverCommandID)
	case o.asyncExec:
		return o.executeAsync(ctx, psrp)
	case o.copyFile != "" || o.fetchFile != "":
		return o.transferFile(processCtx, psrp)
	case o.testConcurrency > 0:
		return o.testConcurrentCommands(ctx, psrp)
	case o.subscribe != "":
		return o.subscribeEvents(processCtx, psrp)
	case o.benchInput > 0:
		if err := benchmarkInput(ctx, psrp, o.benchInput); err != nil {
			printExecutionError("Benchmark input", err)
			return 1
		}
		return 0
	case o.script != "":
		return o.executeScript(ctx, psrp)
	}
	return 0
}

func (o *options) listDisconnectedSessions(ctx context.Context, psrp *client.Client) (status int) {
	sessions, err := psrp.ListDisconnectedSessions(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error listing sessions: %v\n", err)
		return 1
	}

	if len(sessions) == 0 {
		fmt.Println("No disconnected sessions found.")
	} else {
		fmt.Printf("Found %d session(s):\n", len(sessions))
		for i, s := range sessions {
			fmt.Printf("\n%d. ShellID: %s\n", i+1, s.ShellID)
			if s.Name != "" {
				fmt.Printf("   Name: %s\n", s.Name)
			}
			if s.State != "" {
				fmt.Printf("   State: %s\n", s.State)
			}
			if s.Owner != "" {
				fmt.Printf("   Owner: %s\n", s.Owner)
			}
			if len(s.Pipelines) > 0 {
				fmt.Printf("   Pipelines (%d):\n", len(s.Pipelines))
				for _, p := range s.Pipelines {
					fmt.Printf("     - CommandID: %s\n", p.CommandID)
				}
			}
		}
	}

	if o.cleanupSessions && len(sessions) > 0 {
		fmt.Println("\nCleaning up...")
		for _, s := range sessions {
			fmt.Printf("Removing session %s... ", s.ShellID)
			if err := psrp.RemoveDisconnectedSession(ctx, s); err != nil {
				fmt.Printf("Failed: %v\n", err)
				status = 1
			} else {
				fmt.Println("Done")
			}
		}
	}
	return status
}

func (o *options) executeAsync(ctx context.Context, psrp *client.Client) int {
	fmt.Println("Starting async execution...")
	commandID, err := psrp.ExecuteAsync(ctx, o.script)
	if err != nil {
		printExecutionError("Start async execution", err)
		return 1
	}

	shellID := psrp.ShellID()
	poolIDVal := psrp.PoolID()
	fmt.Println("---")
	fmt.Println("Command started in background!")
	fmt.Printf("ShellID: %s\n", shellID)
	fmt.Printf("PoolID: %s\n", poolIDVal)
	fmt.Printf("Pipeline ID: %s\n", commandID)

	if err := psrp.SaveState(o.saveSession); err != nil {
		fmt.Fprintln(os.Stderr, "Could not save the session state")
		return 1
	}
	if err := psrp.Disconnect(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "Could not disconnect the async session")
		return 1
	}

	fmt.Println("Disconnected. Restore the saved session on the same target to recover output.")
	target := fmt.Sprintf("-server %q", psrp.Endpoint())
	if o.useHvSocket {
		target = fmt.Sprintf("-hvsocket -vmid %q", o.vmID)
	} else if !o.useTLS {
		target += " -tls=false"
	}
	if o.configName != "" {
		target += fmt.Sprintf(" -configname %q", o.configName)
	}
	fmt.Printf("Recovery options with the same credentials: %s -restore-session %q -recover %s\n", target, o.saveSession, commandID)
	return 0
}

func (o *options) transferFile(ctx context.Context, psrp *client.Client) int {
	transfer := psrp.CopyFileWithResult
	if o.fetchFile != "" {
		transfer = psrp.FetchFileWithResult
	}
	options := []client.FileTransferOption{
		client.WithChecksumVerification(o.verifyChecksum),
		client.WithNoOverwrite(o.noOverwrite),
		client.WithProgressCallback(newProgressPrinter(os.Stderr)),
	}
	if o.chunkSize != 0 {
		options = append(options, client.WithChunkSize(o.chunkSize))
	}
	if o.concurrency != 0 {
		options = append(options, client.WithMaxConcurrency(o.concurrency))
	}
	start := time.Now()
	result, err := transfer(ctx, o.transferSource, o.transferDestination, options...)
	if err != nil {
		fmt.Fprintf(os.Stderr, "File transfer failed: %v\n", err)
		return 1
	}
	fmt.Printf("Transferred %s in %s.\n", formatBytes(result.BytesTransferred), time.Since(start).Round(time.Millisecond))
	if result.Verified {
		fmt.Println("SHA256 checksum verified.")
	}
	return 0
}

func (o *options) testConcurrentCommands(ctx context.Context, psrp *client.Client) (status int) {
	fmt.Printf("Testing semaphore with %d concurrent commands (MaxRunspaces=%d)...\n", o.testConcurrency, o.maxRunspaces)
	fmt.Println("---")

	var wg sync.WaitGroup
	type workerResult struct {
		message string
		failed  bool
	}
	results := make(chan workerResult, o.testConcurrency)

	for i := 0; i < o.testConcurrency; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			start := time.Now()
			cmdScript := fmt.Sprintf("'Worker %d started'; Start-Sleep 2; 'Worker %d done'", id, id)
			result, err := psrp.Execute(ctx, cmdScript)
			elapsed := time.Since(start)
			if err != nil || result == nil || result.HadErrors || len(result.Output) != 2 {
				results <- workerResult{message: fmt.Sprintf("Worker %d failed after %v", id, elapsed), failed: true}
			} else {
				results <- workerResult{message: fmt.Sprintf("Worker %d completed in %v", id, elapsed)}
			}
		}(i)
	}

	// Wait for all workers and close channel
	go func() {
		wg.Wait()
		close(results)
	}()

	// Print results as they arrive
	for r := range results {
		fmt.Println(r.message)
		if r.failed {
			status = 1
		}
	}
	return status
}

func (o *options) subscribeEvents(ctx context.Context, psrp *client.Client) (status int) {
	fmt.Println("Subscribing to events...")

	sub, err := psrp.Subscribe(ctx, o.subscribe, o.subscription)
	if err != nil {
		fmt.Printf("Error subscribing: %v\n", err)
		return 1
	}
	defer func() {
		if err := sub.Close(); err != nil {
			printExecutionError("Close event subscription", err)
			status = 1
		}
		if dropped := sub.DroppedBatches(); dropped != 0 {
			fmt.Fprintf(os.Stderr, "Dropped %d event batches because the delivery queue was full.\n", dropped)
			status = 1
		}
	}()

	fmt.Println("Subscription active. Waiting for events (Ctrl+C to exit)...")

	if err := readSubscription(sub.Events, sub.Errors, func(event []byte) {
		fmt.Printf("--- EVENT RECEIVED ---\n%s\n----------------------\n", event)
	}); err != nil {
		printExecutionError("Event subscription", err)
		return 1
	}
	fmt.Println("Event channel closed.")
	return 0
}

func readSubscription(events <-chan []byte, errs <-chan error, emit func([]byte)) error {
	warned := false
	for events != nil || errs != nil {
		select {
		case event, ok := <-events:
			if !ok {
				events = nil
				continue
			}
			emit(event)
		case err, ok := <-errs:
			if !ok {
				errs = nil
				continue
			}
			// Subscribe keeps polling after overflow. Drain subsequent events and
			// let subscribeEvents report the final drop count and exit status.
			if errors.Is(err, client.ErrEventBufferFull) {
				if !warned {
					fmt.Fprintln(os.Stderr, "Event buffer full. New batches are being dropped. Use -event-block to pause polling instead.")
					warned = true
				}
				continue
			}
			return err
		}
	}
	return nil
}

func processExitStatus(code int) int {
	if code < 0 || code > 255 {
		return 1
	}
	return code
}

func (o *options) executeScript(ctx context.Context, psrp *client.Client) int {
	fmt.Println("Executing script...")
	fmt.Println("---")
	switch {
	case o.useCmd:
		return executeWinRS(ctx, psrp, o.script)
	case o.testBatch > 0 || o.testSingle > 0:
		return o.executeWithInput(ctx, psrp)
	default:
		return executePowerShell(ctx, psrp, o.script)
	}
}

func executeWinRS(ctx context.Context, psrp *client.Client, script string) int {
	cmdResult, err := psrp.ExecuteCmd(ctx, script)
	if err != nil {
		printExecutionError("Execute command", err)
		return 1
	}

	if cmdResult.Stdout != "" {
		fmt.Println("Output:")
		fmt.Print(cmdResult.Stdout)
	}

	if cmdResult.Stderr != "" {
		fmt.Fprintln(os.Stderr, "The command wrote to stderr.")
	}

	fmt.Printf("\nExit Code: %d\n", cmdResult.ExitCode)

	return processExitStatus(cmdResult.ExitCode)
}

func (o *options) executeWithInput(ctx context.Context, psrp *client.Client) int {
	n, batch := o.testBatch, o.testBatch > 0
	if !batch {
		n = o.testSingle
	}
	timing, err := runInputStream(ctx, psrp, o.script, makeInputItems(n), batch, func(value any) error {
		fmt.Println(formatObject(value))
		return nil
	})
	if err != nil {
		printExecutionError("Run input stream", err)
		return 1
	}
	fmt.Printf("Send time: %s. Pipeline completion time: %s.\n", timing.send, timing.complete)
	return 0
}

func executePowerShell(ctx context.Context, psrp *client.Client, script string) int {
	result, err := psrp.Execute(ctx, script)
	if err != nil {
		printExecutionError("Execute script", err)
		return 1
	}

	fmt.Println("Output:")
	for _, obj := range result.Output {
		fmt.Println(formatObject(obj))
	}

	if len(result.Information) > 0 {
		fmt.Println("Information:")
		for _, obj := range result.Information {
			fmt.Println(formatObject(obj))
		}
	}

	if len(result.Warnings) > 0 {
		fmt.Println("Warnings:")
		for _, obj := range result.Warnings {
			fmt.Println(formatObject(obj))
		}
	}

	if len(result.Verbose) > 0 {
		fmt.Println("Verbose:")
		for _, obj := range result.Verbose {
			fmt.Println(formatObject(obj))
		}
	}

	if len(result.Debug) > 0 {
		fmt.Println("Debug:")
		for _, obj := range result.Debug {
			fmt.Println(formatObject(obj))
		}
	}

	if result.HadErrors {
		fmt.Fprintf(os.Stderr, "PowerShell pipeline reported errors (%d records).\n", len(result.Errors))
		return 1
	}
	return 0
}

func (o *options) disconnectSession(ctx context.Context, psrp *client.Client) int {
	shellID := psrp.ShellID()
	poolIDVal := psrp.PoolID()
	fmt.Printf("\nDisconnecting from shell: %s (PoolID: %s)\n", shellID, poolIDVal)

	if o.saveSession != "" {
		fmt.Printf("Saving session state to %s...\n", o.saveSession)
		if err := psrp.SaveState(o.saveSession); err != nil {
			fmt.Fprintln(os.Stderr, "Could not save the session state")
			return 1
		}
	}

	if err := psrp.Disconnect(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "Error disconnecting: %v\n", err)
		return 1
	}

	fmt.Printf("Disconnected. Reconnect to the same target with -reconnect %s -poolid %s.\n", shellID, poolIDVal)
	return 0
}
