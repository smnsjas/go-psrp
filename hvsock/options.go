package hvsock

import (
	"cmp"
	"errors"
	"time"
)

// Options controls PowerShell Direct connection and packet timeouts. The zero
// value selects the defaults. Earlier context deadlines always take precedence.
type Options struct {
	// AuthTimeout bounds the broker dial and each authentication exchange
	// separately. The default is 10 seconds.
	AuthTimeout time.Duration

	// ReplyIdleTimeout is the gap allowed between fragments of a version or
	// token reply without a NUL terminator. The default is 250 milliseconds.
	// A longer gap can still truncate a reply from a legacy peer.
	ReplyIdleTimeout time.Duration

	// RequireReplyTerminator disables the idle fallback. Only use it when
	// both peers send NUL-terminated replies. Leave ReplyIdleTimeout zero.
	RequireReplyTerminator bool

	// ReadIdleTimeout bounds each wait for PSRP data. Zero disables this
	// timer. The session dispatcher retries idle timeouts between fragments.
	// A timeout during the PSRP handshake or mid-fragment can fail the session.
	ReadIdleTimeout time.Duration

	// WriteTimeout bounds queueing, writing and waiting for a matching
	// acknowledgment for each PSRP packet. The default is 30 seconds.
	WriteTimeout time.Duration
}

// Validate rejects negative durations and conflicting reply framing options.
func (o Options) Validate() error {
	switch {
	case o.AuthTimeout < 0:
		return errors.New("hvsock: AuthTimeout must not be negative")
	case o.ReplyIdleTimeout < 0:
		return errors.New("hvsock: ReplyIdleTimeout must not be negative")
	case o.RequireReplyTerminator && o.ReplyIdleTimeout != 0:
		return errors.New("hvsock: ReplyIdleTimeout cannot be used with RequireReplyTerminator")
	case o.ReadIdleTimeout < 0:
		return errors.New("hvsock: ReadIdleTimeout must not be negative")
	case o.WriteTimeout < 0:
		return errors.New("hvsock: WriteTimeout must not be negative")
	}
	return nil
}

func (o Options) authTimeout() time.Duration {
	return cmp.Or(o.AuthTimeout, 10*time.Second)
}

func (o Options) replyIdleTimeout() time.Duration {
	if o.RequireReplyTerminator {
		return 0
	}
	return cmp.Or(o.ReplyIdleTimeout, 250*time.Millisecond)
}
