package main

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/smnsjas/go-psrp/client"
)

const (
	disconnectCall   = "disconnect"
	saveOriginalCall = "save original"
)

type restoredSessionStub struct {
	pending       int
	disconnectErr error
	saveErr       error
	calls         []string
}

func (s *restoredSessionStub) PendingPipelineCount() int { return s.pending }

func (s *restoredSessionStub) Disconnect(ctx context.Context) error {
	s.calls = append(s.calls, disconnectCall)
	return errors.Join(ctx.Err(), s.disconnectErr)
}

func (s *restoredSessionStub) SaveState(path string) error {
	s.calls = append(s.calls, "save "+path)
	return s.saveErr
}

func TestFinishRestoredSession(t *testing.T) {
	failure := errors.New("test failure")
	for _, tc := range []struct {
		name              string
		original, pending int
		disconnectErr     error
		saveErr           error
		saveAs            string
		wantStrategy      client.CloseStrategy
		wantCalls         []string
	}{
		{"failed first poll", 1, 1, nil, nil, "", client.CloseStrategyForce, []string{disconnectCall}},
		{"sibling pending", 2, 1, nil, nil, "", client.CloseStrategyForce, []string{disconnectCall, saveOriginalCall}},
		{"last result", 1, 0, nil, nil, "", client.CloseStrategyGraceful, []string{saveOriginalCall}},
		{"disconnect failure", 2, 1, failure, nil, "", client.CloseStrategyForce, []string{disconnectCall}},
		{"save failure", 2, 1, nil, failure, "", client.CloseStrategyForce, []string{disconnectCall, saveOriginalCall}},
		{"alternate state file", 2, 1, nil, nil, "alternate", client.CloseStrategyForce, []string{disconnectCall, "save alternate"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			session := &restoredSessionStub{pending: tc.pending, disconnectErr: tc.disconnectErr, saveErr: tc.saveErr}
			strategy, err := finishRestoredSession(t.Context(), session, tc.original, true, false, "original", tc.saveAs)
			if strategy != tc.wantStrategy || !slices.Equal(session.calls, tc.wantCalls) {
				t.Errorf("got strategy %v, calls %v; want %v, %v", strategy, session.calls, tc.wantStrategy, tc.wantCalls)
			}
			wantError := tc.disconnectErr != nil || tc.saveErr != nil
			if (err != nil) != wantError {
				t.Errorf("got error %v; want error = %v", err, wantError)
			}
		})
	}
}

func TestReadSubscriptionContinuesAfterOverflow(t *testing.T) {
	events := make(chan []byte, 1)
	errs := make(chan error)
	go func() {
		errs <- client.ErrEventBufferFull
		close(errs)
		events <- []byte("next batch")
		close(events)
	}()
	var got string
	err := readSubscription(events, errs, func(batch []byte) { got = string(batch) })
	if err != nil || got != "next batch" {
		t.Fatalf("after overflow received %q, err = %v", got, err)
	}
}

func TestReadSubscriptionReportsTerminalError(t *testing.T) {
	events := make(chan []byte)
	errs := make(chan error, 1)
	failure := errors.New("terminal poll failure")
	errs <- failure
	close(events)
	close(errs)
	if err := readSubscription(events, errs, func([]byte) {}); !errors.Is(err, failure) {
		t.Fatalf("got %v, want %v", err, failure)
	}
}

func TestProcessExitStatus(t *testing.T) {
	for code, want := range map[int]int{-1: 1, 0: 0, 42: 42, 255: 255, 256: 1, 512: 1} {
		if got := processExitStatus(code); got != want {
			t.Errorf("status for exit code %d = %d, want %d", code, got, want)
		}
	}
}
