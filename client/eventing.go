package client

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/smnsjas/go-psrp/wsman"
)

// ErrEventBufferFull indicates that an incoming batch was dropped. Errors
// are best effort. Use EventSubscription.DroppedBatches for the total.
var ErrEventBufferFull = errors.New("event buffer full, dropping events")

// EventOverflowPolicy controls delivery when the local event queue fills.
type EventOverflowPolicy uint8

const (
	// EventOverflowDropNewest discards the incoming batch and keeps polling.
	EventOverflowDropNewest EventOverflowPolicy = iota
	// EventOverflowBlock pauses polling until a consumer frees space or the
	// subscription ends. The server may still expire or discard queued events.
	EventOverflowBlock
)

// EventSubscription manages an active event subscription.
type EventSubscription struct {
	// Events receives one raw XML batch per nonempty Pull response.
	Events <-chan []byte
	// Errors receives polling and cleanup errors unless the queue is full.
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
	pullTimeout  time.Duration
	pullOptions  wsman.PullOptions
	overflow     EventOverflowPolicy
	dropped      atomic.Uint64
	done         chan struct{}
	cleanupErr   error
}

// DroppedBatches returns the number of batches dropped by EventOverflowDropNewest,
// including when Errors was full. The count remains available after Close.
func (es *EventSubscription) DroppedBatches() uint64 {
	return es.dropped.Load()
}

// SubscribeOptions contains options for the Subscribe operation.
type SubscribeOptions struct {
	ResourceURI    string              // Defaults to "http://schemas.microsoft.com/wbem/wsman/1/wmi/root/cimv2/*"
	Expires        time.Duration       // Defaults to 10 minutes
	PollInterval   time.Duration       // Defaults to 2 seconds
	PullTimeout    time.Duration       // Client-side timeout per Pull. Defaults to 45 seconds.
	PullOptions    wsman.PullOptions   // Server-side batch size, collection time and operation timeout.
	EventBuffer    int                 // Capacity in XML batches, 1–65536. Zero selects 100.
	ErrorBuffer    int                 // Capacity in errors, 1–65536. Zero selects 10.
	OverflowPolicy EventOverflowPolicy // Defaults to EventOverflowDropNewest.
}

// Validate checks the subscription options with the default network delay.
func (opt SubscribeOptions) Validate() error {
	return opt.normalize(wsman.RequestOptions{})
}

func (opt *SubscribeOptions) normalize(requests wsman.RequestOptions) error {
	const maxBuffer = 1 << 16
	if err := requests.ValidatePull(opt.PullOptions); err != nil {
		return err
	}
	if len(opt.ResourceURI) > 2048 {
		return errors.New("resource URI too long (max 2KB)")
	}
	if opt.Expires < 0 || opt.PollInterval < 0 || opt.PullTimeout < 0 {
		return errors.New("subscription expiry, poll interval and pull timeout must be nonnegative")
	}
	if opt.EventBuffer < 0 || opt.EventBuffer > maxBuffer || opt.ErrorBuffer < 0 || opt.ErrorBuffer > maxBuffer {
		return fmt.Errorf("subscription buffer sizes must be between 0 and %d", maxBuffer)
	}
	if opt.OverflowPolicy != EventOverflowDropNewest && opt.OverflowPolicy != EventOverflowBlock {
		return errors.New("unknown subscription overflow policy")
	}
	opt.ResourceURI = cmp.Or(opt.ResourceURI, "http://schemas.microsoft.com/wbem/wsman/1/wmi/root/cimv2/*")
	opt.Expires = cmp.Or(opt.Expires, 10*time.Minute)
	opt.PollInterval = cmp.Or(opt.PollInterval, 2*time.Second)
	opt.PullTimeout = cmp.Or(opt.PullTimeout, 45*time.Second)
	opt.EventBuffer = cmp.Or(opt.EventBuffer, 100)
	opt.ErrorBuffer = cmp.Or(opt.ErrorBuffer, 10)
	return nil
}

// Subscribe subscribes to specific events using a WQL query.
// It returns an EventSubscription which provides channels for events and errors.
// The subscription will automatically poll for events until Close() is called or the context is canceled.
func (c *Client) Subscribe(ctx context.Context, query string, opts ...SubscribeOptions) (*EventSubscription, error) {
	var opt SubscribeOptions
	if len(opts) > 0 {
		opt = opts[0]
	}
	if err := opt.normalize(c.config.WSManOptions); err != nil {
		return nil, err
	}

	if len(query) > 16384 {
		return nil, fmt.Errorf("query too long (max 16KB)")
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
		events:       make(chan []byte, opt.EventBuffer),
		errors:       make(chan error, opt.ErrorBuffer),
		cancel:       cancel,
		ctx:          ctx,
		pollInterval: opt.PollInterval,
		pullTimeout:  opt.PullTimeout,
		pullOptions:  opt.PullOptions,
		overflow:     opt.OverflowPolicy,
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
			pullCtx, cancel := context.WithTimeout(es.ctx, es.pullTimeout)
			resp, err := es.client.PullWithOptions(pullCtx, es.resourceURI, enumContext, es.pullOptions)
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

			if len(resp.Items.Raw) > 0 && !es.deliver(resp.Items.Raw) {
				return
			}

			// Check EndOfSequence
			if resp.EndOfSequence != nil {
				// Subscription ended server-side
				return
			}
		}
	}
}

// deliver returns false when cancellation interrupts delivery.
func (es *EventSubscription) deliver(batch []byte) bool {
	if es.overflow == EventOverflowBlock {
		select {
		case es.events <- batch:
			return true
		case <-es.ctx.Done():
			return false
		}
	}
	select {
	case es.events <- batch:
	default:
		es.dropped.Add(1)
		select {
		case es.errors <- ErrEventBufferFull:
		default:
		}
	}
	return true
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
