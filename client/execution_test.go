package client

import (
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
