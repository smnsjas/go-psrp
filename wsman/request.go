package wsman

import (
	"cmp"
	"errors"
	"math"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/smnsjas/go-psrp/wsman/transport"
)

// MS-WSMV 3.2.2 bounds the entire operation timer, including network delay.
const (
	maxClientTimer          = math.MaxUint32 * time.Millisecond
	defaultNetworkDelay     = 5 * time.Second
	defaultOperationTimeout = time.Minute
	defaultReceiveTimeout   = time.Second
	defaultPullTimeout      = 20 * time.Second
)

// RequestOptions controls SOAP headers and client timers. The zero value preserves
// the WinRM defaults. HTTP and context deadlines are independent upper bounds.
type RequestOptions struct {
	// Locale is the language requested for messages. DataLocale controls
	// data formatting and defaults to Locale. Shell requests default to en-US.
	Locale, DataLocale string
	// OperationTimeout replaces the 60-second server budget except for Receive
	// and Pull, which have their own limits.
	OperationTimeout time.Duration
	// ReceiveTimeout controls a single Receive poll (default one second).
	// An empty poll does not end the command.
	ReceiveTimeout time.Duration
	// NetworkDelay adds a client-side allowance to each operation timeout.
	// Zero selects 5 seconds. Other values must be whole milliseconds, at
	// least 500 ms. The combined timer must fit in 4,294,967,295 ms.
	NetworkDelay time.Duration
}

var languageTag = regexp.MustCompile(`^[a-zA-Z]{1,8}(-[a-zA-Z0-9]{1,8})*$`)

// Validate checks language tags and the WSMan client timer range.
func (o RequestOptions) Validate() error {
	for _, tag := range []string{o.Locale, o.DataLocale} {
		if tag != "" && !languageTag.MatchString(tag) {
			return errors.New("invalid WSMan language tag")
		}
	}
	if o.OperationTimeout < 0 || o.ReceiveTimeout < 0 {
		return errors.New("WSMan operation and receive timeouts must be nonnegative")
	}
	// The client must also be able to issue a default enumeration Pull.
	operation := cmp.Or(o.OperationTimeout, defaultOperationTimeout)
	receive := cmp.Or(o.ReceiveTimeout, defaultReceiveTimeout)
	return o.validateTimer(max(operation, receive, defaultPullTimeout))
}

func (o RequestOptions) networkDelay() time.Duration {
	return cmp.Or(o.NetworkDelay, defaultNetworkDelay)
}

func (o RequestOptions) validateTimer(timeout time.Duration) error {
	delay := o.networkDelay()
	if delay < 500*time.Millisecond || delay > maxClientTimer || delay%time.Millisecond != 0 {
		return errors.New("WSMan network delay must be 500 to 4294967295 whole milliseconds")
	}
	// Check before adding so even an arbitrary time.Duration cannot overflow.
	if timeout > maxClientTimer-delay {
		return errors.New("WSMan operation timeout plus network delay exceeds the client timer limit")
	}
	return nil
}

// ShellLocales returns the effective message and data languages for a shell.
// Clients resuming the shell must reuse both values (MS-WSMV 3.1.4.5.2).
func (o RequestOptions) ShellLocales() (locale, dataLocale string) {
	locale = cmp.Or(o.Locale, "en-US")
	return locale, cmp.Or(o.DataLocale, locale)
}

// NewClientWithOptions creates a client with a fixed request policy.
func NewClientWithOptions(endpoint string, tr *transport.HTTPTransport, opts RequestOptions) (*Client, error) {
	if err := opts.Validate(); err != nil {
		return nil, err
	}
	c := NewClient(endpoint, tr)
	c.options = opts
	return c, nil
}

// Keep the wire value and the operation timer together without parsing XML durations.
type request struct {
	*Envelope
	timeout time.Duration
}

func (r *request) setTimeout(d time.Duration) {
	r.timeout = d
	if d == time.Minute {
		r.WithOperationTimeout("PT60S")
	} else {
		r.WithOperationTimeout(xmlDuration(d))
	}
}

func (c *Client) newRequest(action string) *request {
	env := NewEnvelope().
		WithAction(action).
		WithMaxEnvelopeSize(500 * 1024).
		WithTo(c.endpoint).
		WithMessageID("uuid:" + strings.ToUpper(uuid.New().String())).
		WithReplyTo(AddressAnonymous).
		WithSessionID(c.SessionID())

	locale, dataLocale := c.options.Locale, cmp.Or(c.options.DataLocale, c.options.Locale)
	switch action {
	// Keep the shell's locale and data locale stable for its entire lifetime.
	case ActionCreate, ActionCommand, ActionSend, ActionReceive, ActionSignal,
		ActionConnect, ActionDisconnect, ActionReconnect, ActionDelete:
		locale, dataLocale = c.options.ShellLocales()
	}
	if locale != "" {
		env.WithLocale(locale)
	}
	if dataLocale != "" {
		env.WithDataLocale(dataLocale)
	}

	req := &request{Envelope: env}
	// MS-WSMV 3.2.4.1.2 recommends 60 seconds. Use shorter application
	// budgets for polling so an idle server releases each request sooner.
	switch action {
	case ActionReceive:
		req.setTimeout(cmp.Or(c.options.ReceiveTimeout, defaultReceiveTimeout))
	case ActionPull:
		req.setTimeout(defaultPullTimeout)
	default:
		req.setTimeout(cmp.Or(c.options.OperationTimeout, defaultOperationTimeout))
	}
	return req
}

func (c *Client) shellRequest(action string, epr *EndpointReference) *request {
	req := c.newRequest(action)
	// Use the returned shell address for WS-Addressing (MS-PSRP 3.1.5.3.2).
	// The HTTP destination stays pinned to the configured endpoint.
	if epr.Address != "" && epr.Address != AddressAnonymous {
		req.WithTo(epr.Address)
	}
	req.WithResourceURI(epr.ResourceURI)
	if action != ActionDelete {
		req.WithShellNamespace()
	}
	for _, s := range epr.Selectors {
		req.WithSelector(s.Name, s.Value)
	}
	return req
}
