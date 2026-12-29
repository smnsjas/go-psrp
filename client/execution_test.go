package client

import (
	"context"
	"errors"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/uuid"
	"github.com/smnsjas/go-psrpcore/messages"
	"github.com/smnsjas/go-psrpcore/pipeline"
	"github.com/smnsjas/go-psrpcore/runspace"
)

func TestClientPipelineChannelCapacity(t *testing.T) {
	for _, n := range []int{-1, pipeline.MaxChannelCapacity + 1} {
		cfg := DefaultConfig()
		cfg.PipelineChannelCapacity = n
		if err := cfg.validateSessionLimits(); err == nil {
			t.Fatalf("invalid capacity %d", n)
		}
	}
	for _, restore := range []bool{false, true} {
		open := func(p *runspace.Pool) error {
			if p.PipelineChannelCapacity() != 7 {
				t.Fatal("pool opened before capacity was set")
			}
			p.ResumeOpened()
			return nil
		}
		b := &MockBackend{
			InitFunc:     func(_ context.Context, p *runspace.Pool) error { return open(p) },
			ReattachFunc: func(_ context.Context, p *runspace.Pool, _ string) error { return open(p) },
		}
		c := &Client{config: Config{PipelineChannelCapacity: 7}, backend: b, connected: true}
		pool, err := c.openPool(t.Context(), b, connectionRequest{poolID: uuid.New(), restore: restore}, nil)
		if err != nil {
			t.Fatal(err)
		}
		c.psrpPool = pool
		var pl *pipeline.Pipeline
		if restore {
			id := uuid.New()
			job := &asyncJob{commandID: id.String(), reader: strings.NewReader("")}
			pl, err = c.prepareRecoveryPipeline(t.Context(), pool, b, job, id, b.ShellID())
		} else {
			pl, _, _, err = c.startPipeline(t.Context(), "1")
		}
		if err != nil {
			t.Fatal(err)
		}
		if cap(pl.Output()) != 7 || cap(pl.Error()) != 7 {
			t.Errorf("restore=%v: unexpected stream capacities", restore)
		}
		pl.Cancel()
		if err = pool.Close(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
}

func TestPipelineChannelTimeout(t *testing.T) {
	for _, tt := range []struct {
		name     string
		recovery bool
		timeout  time.Duration
		want     time.Duration
	}{
		{"core default", false, 0, pipeline.DefaultChannelTimeout},
		{"longer stream timeout", false, 12 * time.Second, 12 * time.Second},
		{"shorter recovery timeout", true, 3 * time.Second, 3 * time.Second},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				pool := runspace.New(&noOpTransport{}, uuid.New())
				pool.ResumeOpened()
				c := &Client{
					config:    Config{PipelineChannelTimeout: tt.timeout},
					backend:   &MockBackend{},
					connected: true,
					psrpPool:  pool,
				}
				var pl *pipeline.Pipeline
				var err error
				if tt.recovery {
					id := uuid.New()
					job := &asyncJob{commandID: id.String(), reader: strings.NewReader("")}
					pl, err = c.prepareRecoveryPipeline(t.Context(), pool, c.backend, job, id, c.backend.ShellID())
				} else {
					pl, _, _, err = c.startPipeline(t.Context(), "1")
				}
				if err != nil {
					t.Fatal(err)
				}
				defer pl.Cancel()
				msg := &messages.Message{Type: messages.MessageTypePipelineOutput}
				for range cap(pl.Output()) {
					if err := pl.HandleMessage(msg); err != nil {
						t.Fatal(err)
					}
				}
				start := time.Now()
				err = pl.HandleMessage(msg)
				if elapsed := time.Since(start); !errors.Is(err, pipeline.ErrBufferFull) || elapsed != tt.want {
					t.Fatalf("full output stream returned %v after %v, want ErrBufferFull after %v", err, elapsed, tt.want)
				}
			})
		})
	}
}
