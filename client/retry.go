package client

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"strings"
	"time"

	"github.com/smnsjas/go-psrpcore/runspace"
)

// isRetryableError determines if an error should trigger command retry.
//
// Retryable errors are transient network/transport issues.
// Pool-level errors (ErrBroken) are NOT retryable here - they're handled
// by the reconnection flow.
func isRetryableError(err error) bool {
	if err == nil {
		return false
	}

	// Non-retryable: Pool permanently closed
	if errors.Is(err, runspace.ErrClosed) {
		return false
	}

	// Non-retryable: Pool broken (handled by reconnection flow)
	if errors.Is(err, runspace.ErrBroken) {
		return false
	}

	// Non-retryable: User canceled
	if errors.Is(err, context.Canceled) {
		return false
	}

	// Retryable: Network timeout
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}

	// Retryable: Connection closed/reset
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}

	// Fallback: String matching for stdlib network errors
	errStr := strings.ToLower(err.Error())
	return strings.Contains(errStr, "connection reset") ||
		strings.Contains(errStr, "connection refused") ||
		strings.Contains(errStr, "i/o timeout") ||
		strings.Contains(errStr, "network is unreachable") ||
		strings.Contains(errStr, "no route to host") ||
		strings.Contains(errStr, "broken pipe")
}

// calculateRetryBackoff computes exponential backoff with cap and optional jitter.
func calculateRetryBackoff(attempt int, policy *RetryPolicy) time.Duration {
	if policy == nil {
		return time.Second
	}

	delay := policy.InitialDelay
	if delay <= 0 {
		delay = 100 * time.Millisecond
	}

	limit := policy.MaxDelay
	if limit <= 0 {
		limit = 5 * time.Second
	}
	multiplier := policy.Multiplier
	if multiplier < 1 || math.IsNaN(multiplier) {
		multiplier = 2
	}
	if attempt > 1 {
		delay = cappedDelay(float64(delay)*math.Pow(multiplier, float64(attempt-1)), limit)
	}
	return min(limit, applyJitter(min(delay, limit), policy.Jitter))
}

// Compare before converting to a duration. MaxInt64 rounds up in float64.
func cappedDelay(delay float64, limit time.Duration) time.Duration {
	if delay >= float64(limit) {
		return limit
	}
	return time.Duration(delay)
}

// applyJitter adds random variation to a duration to prevent thundering herd.
// jitterFactor is a value between 0.0 and 1.0 representing the ± variation.
// Example: jitterFactor=0.1 means ±10% variation.
func applyJitter(d time.Duration, jitterFactor float64) time.Duration {
	if jitterFactor <= 0 || jitterFactor > 1.0 || math.IsNaN(jitterFactor) {
		return d
	}

	// Get cryptographically secure random float in [0, 1)
	randFloat := cryptoRandFloat64()

	// Convert to range [-1, 1) and apply jitter factor
	jitterRange := float64(d) * jitterFactor
	jitter := (randFloat*2 - 1) * jitterRange

	return cappedDelay(float64(d)+jitter, math.MaxInt64)
}

// cryptoRandFloat64 returns a cryptographically secure random float64 in [0, 1).
func cryptoRandFloat64() float64 {
	var b [8]byte
	rand.Read(b[:])
	return float64(binary.LittleEndian.Uint64(b[:])>>11) / (1 << 53)
}
