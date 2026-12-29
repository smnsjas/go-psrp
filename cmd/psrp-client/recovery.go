package main

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/smnsjas/go-psrp/client"
)

type restoredSession interface {
	PendingPipelineCount() int
	Disconnect(context.Context) error
	SaveState(string) error
}

func finishRestoredSession(ctx context.Context, session restoredSession, originalCount int, recovering, disconnect bool,
	restorePath, savePath string,
) (client.CloseStrategy, error) {
	remaining := session.PendingPipelineCount()
	preserve := remaining > 0 || disconnect || savePath != ""
	strategy := client.CloseStrategyGraceful
	if preserve {
		// A failed Disconnect must not be followed by a shell delete.
		strategy = client.CloseStrategyForce
		if err := session.Disconnect(ctx); err != nil {
			return strategy, errors.New("could not disconnect the restored session")
		}
	}
	// A failed first poll leaves the mapping intact. A consumed pipeline
	// must be removed even when recovery returned a pipeline error.
	if savePath != "" || remaining != originalCount || (preserve && !recovering) {
		if savePath == "" {
			savePath = restorePath
		}
		if err := session.SaveState(savePath); err != nil {
			return strategy, errors.New("could not update the restored session state")
		}
	}
	return strategy, nil
}

func recoverPipeline(ctx context.Context, psrp *client.Client, commandID string) int {
	shellID := psrp.ShellID()
	// For HvSocket, we use PoolID as ShellID fallback
	if shellID == "" {
		shellID = psrp.PoolID()
	}

	fmt.Printf("Recovering pipeline %s from shell %s...\n", commandID, shellID)
	result, err := psrp.RecoverPipelineOutput(ctx, shellID, commandID)
	if err != nil {
		printExecutionError("Recover pipeline output", err)
		return 1
	}

	fmt.Println("Recovered Output:")
	for _, obj := range result.Output {
		fmt.Println(formatObject(obj))
	}
	if len(result.Information) > 0 {
		fmt.Println("Information:")
		for _, obj := range result.Information {
			fmt.Println(formatObject(obj))
		}
	}
	if result.HadErrors {
		fmt.Fprintf(os.Stderr, "Recovered pipeline reported errors (%d records).\n", len(result.Errors))
		return 1
	}
	return 0
}
