package client

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/smnsjas/go-psrp/wsman"
)

// EventSubscription manages an active event subscription.
type EventSubscription struct {
	// Events receives the raw XML event items.
	Events <-chan []byte
	// Errors receives any errors encountered during polling.
	Errors <-chan error

	logger       *slog.Logger
	client       *wsman.Client
	sub          *wsman.Subscription
	resourceURI  string
	events       chan []byte
	errors       chan error
	cancel       context.CancelFunc
	ctx          context.Context
	pollInterval time.Duration
	done         chan struct{}
	cleanupErr   error
}

// SubscribeOptions contains options for the Subscribe operation.
type SubscribeOptions struct {
	ResourceURI  string        // Defaults to "http://schemas.microsoft.com/wbem/wsman/1/wmi/root/cimv2/*"
	Expires      time.Duration // Defaults to 10 minutes
	PollInterval time.Duration // Defaults to 2 seconds
}

// Subscribe subscribes to specific events using a WQL query.
// It returns an EventSubscription which provides channels for events and errors.
// The subscription will automatically poll for events until Close() is called or the context is canceled.
func (c *Client) Subscribe(ctx context.Context, query string, opts ...SubscribeOptions) (*EventSubscription, error) {
	// Default options
	opt := SubscribeOptions{
		ResourceURI:  "http://schemas.microsoft.com/wbem/wsman/1/wmi/root/cimv2/*",
		Expires:      10 * time.Minute,
		PollInterval: 2 * time.Second,
	}
	if len(opts) > 0 {
		if opts[0].Expires < 0 || opts[0].PollInterval < 0 {
			return nil, errors.New("subscription expiry and poll interval must be nonnegative")
		}
		if opts[0].ResourceURI != "" {
			opt.ResourceURI = opts[0].ResourceURI
		}
		if opts[0].Expires > 0 {
			opt.Expires = opts[0].Expires
		}
		if opts[0].PollInterval > 0 {
			opt.PollInterval = opts[0].PollInterval
		}
	}

	// Validate inputs
	if len(query) > 16384 {
		return nil, fmt.Errorf("query too long (max 16KB)")
	}
	if len(opt.ResourceURI) > 2048 {
		return nil, fmt.Errorf("resource URI too long (max 2KB)")
	}

	ctx, release, err := c.beginWSManOperation(ctx)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	logger := c.slogLogger
	c.mu.Unlock()
	sub, err := c.wsman.SubscribeWithExpiry(ctx, opt.ResourceURI, query, opt.Expires)
	if err != nil {
		release()
		return nil, fmt.Errorf("subscribe failed: %w", err)
	}

	// 2. Setup subscription object
	ctx, cancel := context.WithTimeout(ctx, opt.Expires)
	es := &EventSubscription{
		logger:       logger,
		client:       c.wsman,
		sub:          sub,
		resourceURI:  opt.ResourceURI,
		events:       make(chan []byte, 100), // Buffer events
		errors:       make(chan error, 10),
		cancel:       cancel,
		ctx:          ctx,
		pollInterval: opt.PollInterval,
		done:         make(chan struct{}),
	}

	c.logInfo("Subscribed to events")

	// Expose read-only channels
	es.Events = es.events
	es.Errors = es.errors

	// 3. Start polling loop
	go func() { defer release(); es.pollLoop() }()

	return es, nil
}

// pollLoop handles the periodic Pull operations.
func (es *EventSubscription) pollLoop() {
	defer es.finish()

	ticker := time.NewTicker(es.pollInterval)
	defer ticker.Stop()

	enumContext := es.sub.EnumerationContext

	for {
		select {
		case <-es.ctx.Done():
			return
		case <-ticker.C:
			if es.ctx.Err() != nil {
				return
			}
			// Perform Pull
			// We use a longer timeout than the server-side limits (MaxTime PT5S / OperationTimeout PT20S)
			pullCtx, cancel := context.WithTimeout(es.ctx, 45*time.Second)
			resp, err := es.client.Pull(pullCtx, es.resourceURI, enumContext, 100)
			cancel()
			if es.ctx.Err() != nil {
				return
			}

			if err != nil {
				if es.reportPullError(err) {
					return
				}
				continue
			}

			// Update context for next pull
			if resp.EnumerationContext != "" {
				enumContext = resp.EnumerationContext
			}

			// Emit events
			if len(resp.Items.Raw) > 0 {
				// The Raw items might contain multiple XML elements if they are not wrapped?
				// Actually, Items.Raw is just the inner XML. It might be a blob of <Item>...</Item> or similar.
				// For now, emit the whole blob. Refining parsing is Phase 3.
				select {
				case es.events <- resp.Items.Raw:
				default:
					select {
					case es.errors <- fmt.Errorf("event buffer full, dropping events"):
					default:
					}
				}
			}

			// Check EndOfSequence
			if resp.EndOfSequence != nil {
				// Subscription ended server-side
				return
			}
		}
	}
}

// reportPullError reports a failed poll and returns whether to end the subscription.
func (es *EventSubscription) reportPullError(err error) bool {
	if es.logger != nil {
		es.logger.Warn("Event poll failed", "error_type", fmt.Sprintf("%T", err))
	}
	select {
	case es.errors <- fmt.Errorf("pull error: %w", err):
	default:
	}

	var fault *wsman.Fault
	if !errors.As(err, &fault) || !fault.IsInvalidEnumerationContext() {
		return false
	}
	if es.logger != nil {
		es.logger.Error("Subscription ended: Invalid Enumeration Context")
	}
	return true
}

// Close unsubscribes and stops the polling loop.
func (es *EventSubscription) Close() error {
	es.cancel()
	<-es.done
	return es.cleanupErr
}

func (es *EventSubscription) finish() {
	es.cancel()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	es.cleanupErr = es.client.Unsubscribe(ctx, es.sub)
	if es.cleanupErr != nil {
		select {
		case es.errors <- es.cleanupErr:
		default:
		}
	}
	close(es.events)
	close(es.errors)
	close(es.done)
}
