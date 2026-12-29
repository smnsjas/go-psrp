package wsman

import (
	"cmp"
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/smnsjas/go-psrp/wsman/transport"
)

// RequestOptions controls SOAP request headers. The zero value preserves
// the WinRM defaults. HTTP and context deadlines are independent upper bounds.
type RequestOptions struct {
	// Locale is the language requested for messages. DataLocale controls
	// data formatting and defaults to Locale. Shell requests default to en-US.
	Locale, DataLocale string
	// OperationTimeout replaces the 60-second server budget for operations
	// such as Create, Command, Send and Connect.
	OperationTimeout time.Duration
	// ReceiveTimeout controls a single Receive poll (default one second).
	// An empty poll does not end the command.
	ReceiveTimeout time.Duration
}

var languageTag = regexp.MustCompile(`^[a-zA-Z]{1,8}(-[a-zA-Z0-9]{1,8})*$`)

// Validate checks the shape of language tags and rejects negative durations.
func (o RequestOptions) Validate() error {
	for _, tag := range []string{o.Locale, o.DataLocale} {
		if tag != "" && !languageTag.MatchString(tag) {
			return errors.New("invalid WSMan language tag")
		}
	}
	if o.OperationTimeout < 0 || o.ReceiveTimeout < 0 {
		return errors.New("WSMan operation and receive timeouts must be nonnegative")
	}
	return nil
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

// newRequest keeps message, session, and locale headers consistent across
// single and batched requests. Keep optional headers absent by default on
// operations that previously omitted them.
func (c *Client) newRequest(action string) *Envelope {
	env := NewEnvelope().
		WithAction(action).
		WithTo(c.endpoint).
		WithMessageID("uuid:" + strings.ToUpper(uuid.New().String())).
		WithReplyTo(AddressAnonymous).
		WithSessionID(c.SessionID())

	locale := c.options.Locale
	switch action {
	case ActionCreate, ActionCommand, ActionSend, ActionReceive, ActionSignal, ActionConnect:
		locale = cmp.Or(locale, "en-US")
	}
	if locale != "" {
		env.WithLocale(locale)
	}
	if dataLocale := cmp.Or(c.options.DataLocale, locale); dataLocale != "" {
		env.WithDataLocale(dataLocale)
	}

	switch action {
	case ActionReceive:
		env.WithOperationTimeout(xmlDuration(cmp.Or(c.options.ReceiveTimeout, time.Second)))
	case ActionPull:
		// Event pulls have their own MaxTime and server-side timeout.
		env.WithOperationTimeout("PT20S")
	case ActionCreate, ActionCommand, ActionSend, ActionConnect, ActionSubscribe, ActionUnsubscribe, ActionEnumerate:
		timeout := "PT60S"
		if c.options.OperationTimeout > 0 {
			timeout = xmlDuration(c.options.OperationTimeout)
		}
		env.WithOperationTimeout(timeout)
	}
	return env
}
