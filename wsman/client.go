package wsman

import (
	"context"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/smnsjas/go-psrp/wsman/transport"
)

// Client is a WSMan client for communicating with WinRM endpoints.
type Client struct {
	endpoint  string
	transport *transport.HTTPTransport
	sessionMu sync.RWMutex
	sessionID string

	// MaxSendSize is the maximum estimated SOAP body size (bytes)
	// for a single Send request. When SendMulti accumulates streams
	// exceeding this limit, it flushes intermediate batches.
	// Zero means use DefaultMaxSendSize.
	MaxSendSize int

	// MaxStreamsPerSend is the maximum number of <rsp:Stream> elements
	// per Send request. Prevents overloading the server-side provider.
	// Zero means use DefaultMaxStreamsPerSend.
	MaxStreamsPerSend int
}

// DefaultMaxSendSize is 450KB, leaving headroom within WinRM's
// default 500KB MaxEnvelopeSizekb for SOAP headers (~2KB).
const DefaultMaxSendSize = 450 * 1024

// DefaultMaxStreamsPerSend caps the number of <rsp:Stream> elements
// per Send request. WinRM providers can crash (error 1726) when
// receiving too many streams in a single POST, even if the envelope
// size is within limits. 100 is empirically safe.
const DefaultMaxStreamsPerSend = 100

// streamOverhead is the estimated XML wrapper bytes per <rsp:Stream>
// element (tag names, attributes, CommandId UUID, whitespace).
const streamOverhead = 150

const (
	shellStreamStdout      = "stdout"
	shellStreamStderr      = "stderr"
	winRSOutputStreams     = shellStreamStdout + " " + shellStreamStderr
	connectResponseElement = "ConnectResponse"
)

// NewClient creates a new WSMan client.
func NewClient(endpoint string, tr *transport.HTTPTransport) *Client {
	return &Client{
		endpoint:  endpoint,
		transport: tr,
		sessionID: "uuid:" + strings.ToUpper(uuid.New().String()),
	}
}

// SetTransport sets the HTTP transport (useful for testing/mocking).
func (c *Client) SetTransport(tr *transport.HTTPTransport) {
	c.transport = tr
}

// SetSessionID sets the WSMan session ID for the client.
func (c *Client) SetSessionID(sessionID string) {
	c.sessionMu.Lock()
	defer c.sessionMu.Unlock()
	c.sessionID = sessionID
}

// SessionID returns the session identifier used for new requests.
func (c *Client) SessionID() string {
	c.sessionMu.RLock()
	defer c.sessionMu.RUnlock()
	return c.sessionID
}

// ReceiveResult contains the result of a Receive operation.
type ReceiveResult struct {
	Stdout       []byte
	Stderr       []byte
	CommandState string
	ExitCode     int
	Done         bool
}

// Create creates a new shell and returns its endpoint reference.
// For PowerShell remoting, creationXML carries the base64-encoded PSRP handshake.
func (c *Client) Create(ctx context.Context, options map[string]string, creationXML string) (*EndpointReference, error) {
	resourceURI := options["ResourceURI"]
	if resourceURI == "" {
		resourceURI = ResourceURIPowerShell
	}
	return c.create(ctx, resourceURI, options, creationXML, "", nil)
}

// CreateWinRSShell creates a text-based WinRS shell with shell-local settings.
func (c *Client) CreateWinRSShell(ctx context.Context, options map[string]string, workingDirectory string, environment map[string]string) (*EndpointReference, error) {
	return c.create(ctx, ResourceURIWinRS, options, "", workingDirectory, environment)
}

func (c *Client) create(ctx context.Context, resourceURI string, options map[string]string, creationXML, workingDirectory string, environment map[string]string) (*EndpointReference, error) {
	env := NewEnvelope().
		WithAction(ActionCreate).
		WithTo(c.endpoint).
		WithResourceURI(resourceURI).
		WithMaxEnvelopeSize(512000).
		WithOperationTimeout("PT60S").
		WithMessageID("uuid:" + strings.ToUpper(uuid.New().String())).
		WithReplyTo(AddressAnonymous).
		WithSessionID(c.SessionID()).
		WithLocale("en-US").
		WithDataLocale("en-US").
		WithShellNamespace()

	idleTimeout := "PT30M"
	for _, name := range slices.Sorted(maps.Keys(options)) {
		value := options[name]
		switch name {
		case "ResourceURI":
		case "protocolversion":
			env.WithOptionMustComply(name, value)
		case "IdleTimeout":
			idleTimeout = value
		default:
			env.WithOption(name, value)
		}
	}

	type variable struct {
		Name  string `xml:"Name,attr"`
		Value string `xml:",chardata"`
	}
	type environmentVariables struct {
		Variables []variable `xml:"rsp:Variable"`
	}
	payload := struct {
		XMLName          xml.Name              `xml:"rsp:Shell"`
		ShellID          string                `xml:"ShellId,attr"`
		Environment      *environmentVariables `xml:"rsp:Environment,omitempty"`
		WorkingDirectory string                `xml:"rsp:WorkingDirectory,omitempty"`
		IdleTimeout      string                `xml:"rsp:IdleTimeOut"`
		InputStreams     string                `xml:"rsp:InputStreams"`
		OutputStreams    string                `xml:"rsp:OutputStreams"`
		CreationXML      string                `xml:"http://schemas.microsoft.com/powershell creationXml,omitempty"`
	}{
		ShellID:          strings.ToUpper(uuid.New().String()),
		WorkingDirectory: workingDirectory,
		IdleTimeout:      idleTimeout,
		InputStreams:     "stdin pr",
		OutputStreams:    shellStreamStdout,
		CreationXML:      creationXML,
	}
	if resourceURI == ResourceURIWinRS {
		payload.InputStreams = "stdin"
		payload.OutputStreams = winRSOutputStreams
	}
	// Encode Environment only when variables are present.
	if len(environment) > 0 {
		payload.Environment = &environmentVariables{Variables: make([]variable, 0, len(environment))}
		for _, name := range slices.Sorted(maps.Keys(environment)) {
			payload.Environment.Variables = append(payload.Environment.Variables, variable{Name: name, Value: environment[name]})
		}
	}
	body, err := xml.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("encode shell creation body: %w", err)
	}

	var resp createResponse
	if err := c.receiveEnvelope(ctx, env.WithBody(body), xml.Name{Local: "ResourceCreated"}, &resp); err != nil {
		return nil, fmt.Errorf("create shell: %w", err)
	}
	epr := &EndpointReference{
		Address:     resp.Address,
		ResourceURI: resp.ReferenceParameters.ResourceURI,
		Selectors:   resp.ReferenceParameters.SelectorSet.Selectors,
	}

	if epr.ResourceURI == "" {
		epr.ResourceURI = resourceURI
	}
	if epr.Address == "" {
		epr.Address = c.endpoint
	}

	return epr, nil
}

// Command creates a new command (Pipeline) in the shell and returns the command ID.
// For PSRP: commandID is a GUID, arguments is empty (PSRP doesn't use them).
// For WinRS: commandID is the executable, arguments are the command-line args.
func (c *Client) Command(ctx context.Context, epr *EndpointReference, commandID, arguments string) (string, error) {
	env := NewEnvelope().
		WithAction(ActionCommand).
		WithTo(c.endpoint).
		WithResourceURI(epr.ResourceURI).
		WithMessageID("uuid:" + strings.ToUpper(uuid.New().String())).
		WithReplyTo(AddressAnonymous).
		WithSessionID(c.SessionID()).
		WithLocale("en-US").
		WithDataLocale("en-US").
		WithMaxEnvelopeSize(512000).
		WithOperationTimeout("PT60S").
		WithShellNamespace()

	// Add all selectors
	for _, s := range epr.Selectors {
		env.WithSelector(s.Name, s.Value)
	}

	payload := struct {
		XMLName   xml.Name `xml:"rsp:CommandLine"`
		CommandID string   `xml:"CommandId,attr,omitempty"`
		Command   string   `xml:"rsp:Command"`
		Arguments string   `xml:"rsp:Arguments,omitempty"`
	}{CommandID: commandID, Arguments: arguments}
	if epr.ResourceURI == ResourceURIWinRS {
		payload.CommandID = strings.ToUpper(uuid.New().String())
		payload.Command = commandID
	}
	body, err := xml.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("encode command: %w", err)
	}

	var resp commandResponse
	if err := c.receiveEnvelope(ctx, env.WithBody(body), xml.Name{Space: NsShell, Local: "CommandResponse"}, &resp); err != nil {
		return "", fmt.Errorf("create command: %w", err)
	}
	if !ValidCommandID(resp.CommandID) {
		return "", errors.New("command response is missing a valid command ID")
	}
	return resp.CommandID, nil
}

// Send sends data to a command's input stream.
func (c *Client) Send(ctx context.Context, epr *EndpointReference, commandID, stream string, data []byte) error {
	encoded := base64.StdEncoding.EncodeToString(data)

	env := NewEnvelope().
		WithAction(ActionSend).
		WithTo(c.endpoint).
		WithResourceURI(epr.ResourceURI).
		WithMessageID("uuid:" + strings.ToUpper(uuid.New().String())).
		WithReplyTo(AddressAnonymous).
		WithMaxEnvelopeSize(512000).
		WithOperationTimeout("PT60S").
		WithSessionID(c.SessionID()).
		WithLocale("en-US").
		WithDataLocale("en-US").
		WithShellNamespace()

	for _, s := range epr.Selectors {
		env.WithSelector(s.Name, s.Value)
	}

	var streamNode string
	stream = xmlText(stream)
	if commandID != "" {
		streamNode = `<rsp:Stream Name="` + stream + `" CommandId="` + xmlText(commandID) + `">` + encoded + `</rsp:Stream>`
	} else {
		streamNode = `<rsp:Stream Name="` + stream + `">` + encoded + `</rsp:Stream>`
	}

	env.WithBody([]byte(`<rsp:Send xmlns:rsp="` + NsShell + `">
  ` + streamNode + `
</rsp:Send>`))

	_, err := c.sendEnvelope(ctx, env)
	if err != nil {
		return fmt.Errorf("send: %w", err)
	}

	return nil
}

// SendMulti sends multiple data slices to a command's input stream.
// Each slice becomes a separate <rsp:Stream> element. Slices are
// automatically chunked into multiple HTTP requests if the estimated
// envelope size would exceed MaxSendSize (default 450KB).
//
// If dataSlices is empty, this is a no-op. If it contains one element,
// this behaves identically to Send.
func (c *Client) SendMulti(ctx context.Context, epr *EndpointReference,
	commandID, stream string, dataSlices [][]byte) error {

	if len(dataSlices) == 0 {
		return nil
	}

	// Fast path: single slice delegates to Send
	if len(dataSlices) == 1 {
		return c.Send(ctx, epr, commandID, stream, dataSlices[0])
	}

	maxBody := c.MaxSendSize
	if maxBody <= 0 {
		maxBody = DefaultMaxSendSize
	}

	maxStreams := c.MaxStreamsPerSend
	if maxStreams <= 0 {
		maxStreams = DefaultMaxStreamsPerSend
	}

	// sendWrapOverhead accounts for the <rsp:Send> open/close tags.
	const sendWrapOverhead = 100

	var batch [][]byte
	// Pre-allocate batch capacity to avoid resizing
	batchCap := len(dataSlices)
	if maxStreams < batchCap {
		batchCap = maxStreams
	}
	batch = make([][]byte, 0, batchCap)
	batchSize := sendWrapOverhead

	for _, data := range dataSlices {
		encodedLen := base64.StdEncoding.EncodedLen(len(data))
		streamSize := encodedLen + streamOverhead

		// Flush if adding this stream would exceed size or count limits.
		// Always allow at least one stream per batch to avoid infinite loops
		// when a single fragment exceeds the size limit.
		if (batchSize+streamSize > maxBody || len(batch) >= maxStreams) && len(batch) > 0 {
			if err := c.sendStreamBatch(ctx, epr, commandID, stream, batch, batchSize); err != nil {
				return err
			}
			batch = batch[:0]
			batchSize = sendWrapOverhead
		}

		batch = append(batch, data)
		batchSize += streamSize
	}

	// Send remaining
	if len(batch) > 0 {
		return c.sendStreamBatch(ctx, epr, commandID, stream, batch, batchSize)
	}

	return nil
}

// sendStreamBatch constructs and sends a single SOAP envelope containing
// multiple <rsp:Stream> elements. estimatedSize hints at pre-allocation.
func (c *Client) sendStreamBatch(ctx context.Context, epr *EndpointReference,
	commandID, stream string, dataSlices [][]byte, estimatedSize int) error {

	// Check context before doing work.
	select {
	case <-ctx.Done():
		return ctx.Err()
	default:
	}

	env := NewEnvelope().
		WithAction(ActionSend).
		WithTo(c.endpoint).
		WithResourceURI(epr.ResourceURI).
		WithMessageID("uuid:" + strings.ToUpper(uuid.New().String())).
		WithReplyTo(AddressAnonymous).
		WithMaxEnvelopeSize(512000).
		WithOperationTimeout("PT60S").
		WithSessionID(c.SessionID()).
		WithLocale("en-US").
		WithDataLocale("en-US").
		WithShellNamespace()

	for _, s := range epr.Selectors {
		env.WithSelector(s.Name, s.Value)
	}

	var body strings.Builder
	body.Grow(estimatedSize) // Pre-allocate estimated capacity
	body.WriteString(`<rsp:Send xmlns:rsp="` + NsShell + `">`)
	stream = xmlText(stream)
	commandID = xmlText(commandID)
	for _, data := range dataSlices {
		encoded := base64.StdEncoding.EncodeToString(data)
		body.WriteString("\n  ")
		if commandID != "" {
			body.WriteString(`<rsp:Stream Name="` + stream + `" CommandId="` + commandID + `">`)
		} else {
			body.WriteString(`<rsp:Stream Name="` + stream + `">`)
		}
		body.WriteString(encoded)
		body.WriteString(`</rsp:Stream>`)
	}
	body.WriteString("\n</rsp:Send>")

	env.WithBody([]byte(body.String()))

	_, err := c.sendEnvelope(ctx, env)
	if err != nil {
		return fmt.Errorf("send multi: %w", err)
	}

	return nil
}

// Receive retrieves output from a command's output streams.
func (c *Client) Receive(ctx context.Context, epr *EndpointReference, commandID string) (*ReceiveResult, error) {
	env := NewEnvelope().
		WithAction(ActionReceive).
		WithTo(c.endpoint).
		WithResourceURI(epr.ResourceURI).
		WithMessageID("uuid:"+strings.ToUpper(uuid.New().String())).
		WithReplyTo(AddressAnonymous).
		WithMaxEnvelopeSize(512000).
		WithOperationTimeout("PT1S").
		WithSessionID(c.SessionID()).
		WithLocale("en-US").
		WithDataLocale("en-US").
		WithOption("WSMAN_CMDSHELL_OPTION_KEEPALIVE", "True").
		WithShellNamespace()

	for _, s := range epr.Selectors {
		env.WithSelector(s.Name, s.Value)
	}

	streamNames := shellStreamStdout
	if epr.ResourceURI == ResourceURIWinRS {
		streamNames = winRSOutputStreams
	}
	payload := struct {
		XMLName xml.Name `xml:"rsp:Receive"`
		Desired struct {
			CommandID string `xml:"CommandId,attr,omitempty"`
			Names     string `xml:",chardata"`
		} `xml:"rsp:DesiredStream"`
	}{}
	payload.Desired.CommandID = commandID
	payload.Desired.Names = streamNames
	body, err := xml.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("encode receive: %w", err)
	}

	var resp receiveResponse
	if err := c.receiveEnvelope(ctx, env.WithBody(body), xml.Name{Local: "ReceiveResponse"}, &resp); err != nil {
		var fault *Fault
		if errors.As(err, &fault) && fault.IsTimeout() {
			return &ReceiveResult{}, nil
		}
		return nil, fmt.Errorf("receive: %w", err)
	}

	result := &ReceiveResult{CommandState: resp.CommandState.State}
	var decodeErrors []error
	for _, stream := range resp.Streams {
		decoded, err := base64.StdEncoding.DecodeString(stream.Content)
		if err != nil {
			streamCommandID := stream.CommandID
			if streamCommandID == "" {
				streamCommandID = commandID
			}
			decodeErrors = append(decodeErrors, &StreamDecodeError{
				Stream: stream.Name, CommandID: streamCommandID, Err: err,
			})
			continue
		}
		switch stream.Name {
		case shellStreamStdout:
			result.Stdout = append(result.Stdout, decoded...)
		case shellStreamStderr:
			result.Stderr = append(result.Stderr, decoded...)
		}
	}

	if resp.CommandState.ExitCode != nil {
		result.ExitCode = *resp.CommandState.ExitCode
		result.Done = true
	}
	return result, errors.Join(decodeErrors...)
}

// Signal sends a signal to a command.
func (c *Client) Signal(ctx context.Context, epr *EndpointReference, commandID, code string) error {
	env := NewEnvelope().
		WithAction(ActionSignal).
		WithTo(c.endpoint).
		WithResourceURI(epr.ResourceURI).
		WithMessageID("uuid:" + strings.ToUpper(uuid.New().String())).
		WithReplyTo(AddressAnonymous).
		WithSessionID(c.SessionID()).
		WithLocale("en-US").
		WithDataLocale("en-US").
		WithShellNamespace()

	for _, s := range epr.Selectors {
		env.WithSelector(s.Name, s.Value)
	}

	env.WithBody([]byte(`<rsp:Signal xmlns:rsp="` + NsShell + `" CommandId="` + xmlText(commandID) + `">
  <rsp:Code>` + xmlText(code) + `</rsp:Code>
</rsp:Signal>`))

	_, err := c.sendEnvelope(ctx, env)
	if err != nil {
		return fmt.Errorf("signal: %w", err)
	}

	return nil
}

// Delete deletes a shell.
func (c *Client) Delete(ctx context.Context, epr *EndpointReference) error {
	env := NewEnvelope().
		WithAction(ActionDelete).
		WithTo(c.endpoint).
		WithResourceURI(epr.ResourceURI).
		WithMessageID("uuid:" + uuid.New().String()).
		WithSessionID(c.SessionID()).
		WithReplyTo(AddressAnonymous)

	for _, s := range epr.Selectors {
		env.WithSelector(s.Name, s.Value)
	}

	_, err := c.sendEnvelope(ctx, env)
	if err != nil {
		return fmt.Errorf("delete shell: %w", err)
	}

	return nil
}

// sendEnvelope marshals and sends a SOAP envelope, returning the response body.
func (c *Client) sendEnvelope(ctx context.Context, env *Envelope) ([]byte, error) {
	return c.exchangeEnvelope(ctx, env, xml.Name{}, nil)
}

func (c *Client) receiveEnvelope(ctx context.Context, env *Envelope, expected xml.Name, out any) error {
	_, err := c.exchangeEnvelope(ctx, env, expected, out)
	return err
}

func (c *Client) exchangeEnvelope(ctx context.Context, env *Envelope, expected xml.Name, out any) ([]byte, error) {
	body, err := env.Marshal()
	if err != nil {
		return nil, fmt.Errorf("marshal envelope: %w", err)
	}
	if limit := env.Header.MaxEnvelopeSize; limit != nil && len(body) > limit.Value {
		return nil, fmt.Errorf("SOAP envelope size %d exceeds %d bytes", len(body), limit.Value)
	}
	respBody, postErr := c.transport.Post(ctx, c.endpoint, body)
	if err := checkSOAPResponse(respBody, postErr, expected, out); err != nil {
		return nil, err
	}
	return respBody, nil
}

func checkSOAPResponse(data []byte, postErr error, expected xml.Name, out any) error {
	if postErr != nil {
		if len(data) > 0 {
			if fault, err := ParseFault(data); err == nil && fault != nil {
				return fault
			}
		}
		return postErr
	}
	fault, err := decodeSOAPResponse(data, expected, out)
	if err != nil {
		return err
	}
	if fault != nil {
		return fault
	}
	return nil
}

// CloseIdleConnections closes idle connections in the underlying transport.
func (c *Client) CloseIdleConnections() {
	c.transport.CloseIdleConnections()
}

// Close closes the transport and releases its authentication resources.
func (c *Client) Close() error {
	return c.transport.Close()
}

type createResponse struct {
	Address             string `xml:"Address"`
	ReferenceParameters struct {
		ResourceURI string `xml:"ResourceURI"`
		SelectorSet struct {
			Selectors []Selector `xml:"Selector"`
		} `xml:"SelectorSet"`
	} `xml:"ReferenceParameters"`
}

type commandResponse struct {
	CommandID string `xml:"CommandId"`
}

type receiveResponse struct {
	Streams []struct {
		Name      string `xml:"Name,attr"`
		CommandID string `xml:"CommandId,attr"`
		Content   string `xml:",chardata"`
	} `xml:"Stream"`
	CommandState struct {
		State    string `xml:"State,attr"`
		ExitCode *int   `xml:"ExitCode"`
	} `xml:"CommandState"`
}

// StreamDecodeError reports a corrupt stream in a Receive response. Other
// streams in the response may still be returned with the error.
type StreamDecodeError struct {
	Stream    string
	CommandID string
	Err       error
}

func (e *StreamDecodeError) Error() string {
	return fmt.Sprintf("decode WSMan %q stream for command %q: %v", e.Stream, e.CommandID, e.Err)
}

func (e *StreamDecodeError) Unwrap() error {
	return e.Err
}

// Disconnect disconnects the shell on the server without closing it.
// The shell remains active and can be reconnected to later.
func (c *Client) Disconnect(ctx context.Context, epr *EndpointReference) error {
	env := NewEnvelope().
		WithAction(ActionDisconnect).
		WithTo(c.endpoint).
		WithResourceURI(epr.ResourceURI).
		WithMessageID("uuid:" + strings.ToUpper(uuid.New().String())).
		WithReplyTo(AddressAnonymous).
		WithSessionID(c.SessionID()).
		WithShellNamespace()

	for _, s := range epr.Selectors {
		env.WithSelector(s.Name, s.Value)
	}

	// Payload is empty for Disconnect
	// But we need a Body with Disconnect element
	// <w:Disconnect />
	body := struct {
		XMLName xml.Name `xml:"rsp:Disconnect"`
		Rsp     string   `xml:"xmlns:rsp,attr"`
	}{
		Rsp: NsShell,
	}
	bodyBytes, err := xml.Marshal(body)
	if err != nil {
		return fmt.Errorf("marshal disconnect body: %w", err)
	}
	env.WithBody(bodyBytes)

	_, err = c.sendEnvelope(ctx, env)
	return err
}

// Reconnect reconnects to a disconnected shell.
func (c *Client) Reconnect(ctx context.Context, shellID string) error {
	// Reconnect is special: We only have the ShellID from the user.
	// We must assume standard ResourceURI and just ShellID selector.
	// NOTE: This assumes Reconnect doesn't require extra selectors the server generated during Create.
	// If it DOES, then the user must provide ALL selectors, which is hard.
	// For now, valid assumption is ShellID is unique enough for Reconnect.

	env := NewEnvelope().
		WithAction(ActionReconnect).
		WithTo(c.endpoint).
		WithResourceURI(ResourceURIPowerShell).
		WithMessageID("uuid:"+strings.ToUpper(uuid.New().String())).
		WithReplyTo(AddressAnonymous).
		WithSessionID(c.SessionID()).
		WithShellNamespace().
		WithSelector("ShellId", shellID)

	// <w:Reconnect />
	body := struct {
		XMLName xml.Name `xml:"rsp:Reconnect"`
		Rsp     string   `xml:"xmlns:rsp,attr"`
	}{
		Rsp: NsShell,
	}
	bodyBytes, err := xml.Marshal(body)
	if err != nil {
		return fmt.Errorf("marshal reconnect body: %w", err)
	}
	env.WithBody(bodyBytes)

	_, err = c.sendEnvelope(ctx, env)
	if err != nil {
		return fmt.Errorf("reconnect: %w", err)
	}

	return nil
}

// Connect connects to an existing disconnected shell using WSManConnectShellEx semantics.
// This is for NEW clients connecting to a session disconnected by a different client.
// The connectXML should contain base64-encoded PSRP handshake data
// (SessionCapability + ConnectRunspacePool messages).
// Returns the base64-decoded response data from the server.
func (c *Client) Connect(ctx context.Context, shellID string, connectXML string) ([]byte, error) {
	return c.ConnectWithResourceURI(ctx, shellID, connectXML, ResourceURIPowerShell)
}

// ValidCommandID accepts bounded opaque server identifiers. PSRP pipeline
// IDs are separate UUIDs and must not be substituted for this value.
func ValidCommandID(id string) bool {
	return id != "" && len(id) <= 2048 && utf8.ValidString(id) && strings.IndexFunc(id, func(r rune) bool { return unicode.IsControl(r) || unicode.IsSpace(r) || r == 0xfffe || r == 0xffff }) < 0
}

func (c *Client) connectEnvelope(shellID, resourceURI string) *Envelope {
	return NewEnvelope().
		WithAction(ActionConnect).
		WithTo(c.endpoint).
		WithResourceURI(resourceURI).
		WithMessageID("uuid:"+strings.ToUpper(uuid.New().String())).
		WithReplyTo(AddressAnonymous).
		WithSessionID(c.SessionID()).
		WithShellNamespace().
		WithMaxEnvelopeSize(512000).
		WithOperationTimeout("PT60S").
		WithLocale("en-US").
		WithDataLocale("en-US").
		WithOptionMustComply("ProtocolVersion", "2.2").
		WithSelector("ShellId", shellID)
}

// ConnectCommand attaches to a disconnected command after the shell Connect.
// The command ID is the server's exact CommandResponse value (MS-PSRP 3.1.5.3.14).
func (c *Client) ConnectCommand(ctx context.Context, shellID, resourceURI, commandID string) error {
	if shellID == "" || resourceURI == "" || !ValidCommandID(commandID) {
		return errors.New("invalid reconnect target")
	}
	body, err := xml.Marshal(struct {
		XMLName   xml.Name `xml:"rsp:Connect"`
		CommandID string   `xml:"CommandId,attr"`
	}{CommandID: commandID})
	if err != nil {
		return err
	}
	env := c.connectEnvelope(shellID, resourceURI).WithBody(body)
	return c.receiveEnvelope(ctx, env, xml.Name{Space: NsShell, Local: connectResponseElement}, &struct{}{})
}

// ConnectWithResourceURI reconnects to a disconnected PowerShell endpoint using its resource URI.
func (c *Client) ConnectWithResourceURI(ctx context.Context, shellID, connectXML, resourceURI string) ([]byte, error) {
	if resourceURI == "" {
		return nil, errors.New("missing resource URI for the disconnected shell")
	}
	env := c.connectEnvelope(shellID, resourceURI)
	payload := struct {
		XMLName    xml.Name `xml:"rsp:Connect"`
		ConnectXML string   `xml:"http://schemas.microsoft.com/powershell connectXml"`
	}{ConnectXML: connectXML}
	body, err := xml.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("encode connect request: %w", err)
	}
	var resp struct {
		ConnectResponseXML []string `xml:"http://schemas.microsoft.com/powershell connectResponseXml"`
	}
	if err := c.receiveEnvelope(ctx, env.WithBody(body), xml.Name{Space: NsShell, Local: connectResponseElement}, &resp); err != nil {
		return nil, fmt.Errorf("connect: %w", err)
	}
	if len(resp.ConnectResponseXML) != 1 {
		return nil, errors.New("expected one connectResponseXml payload")
	}
	encoded := strings.Map(func(r rune) rune {
		if r == ' ' || r == '\t' || r == '\r' || r == '\n' {
			return -1
		}
		return r
	}, resp.ConnectResponseXML[0])
	data, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("decode connect response: %w", err)
	}
	if len(data) == 0 {
		return nil, errors.New("missing connectResponseXml payload")
	}
	return data, nil
}

// Subscribe subscribes to an event source.
func (c *Client) Subscribe(ctx context.Context, resourceURI string, filter string) (*Subscription, error) {
	return c.SubscribeWithExpiry(ctx, resourceURI, filter, 10*time.Minute)
}

// SubscribeWithExpiry creates a pull subscription with the requested positive lifetime.
func (c *Client) SubscribeWithExpiry(ctx context.Context, resourceURI, filter string, expires time.Duration) (*Subscription, error) {
	if expires <= 0 {
		return nil, errors.New("subscription expiry must be positive")
	}
	env := NewEnvelope().
		WithAction(ActionSubscribe).
		WithTo(c.endpoint).
		WithResourceURI(resourceURI).
		WithMessageID("uuid:"+strings.ToUpper(uuid.New().String())).
		WithReplyTo(AddressAnonymous).
		WithSessionID(c.SessionID()).
		WithMaxEnvelopeSize(512000).
		WithOperationTimeout("PT60S").
		WithOption("WSMAN_CMDSHELL_OPTION_KEEPALIVE", "True")

	// Subscribe Body
	body := Subscribe{
		Wse: NsEventing,
		Delivery: Delivery{
			Mode: DeliveryModePull,
		},
		Expires: subscriptionDuration(expires),
		Filter: Filter{
			Dialect: "http://schemas.microsoft.com/wbem/wsman/1/WQL",
			Query:   filter,
		},
	}

	bodyBytes, err := xml.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("marshal subscribe body: %w", err)
	}
	env.WithBody(bodyBytes)

	var resp SubscribeResponse
	if err := c.receiveEnvelope(ctx, env, xml.Name{Local: "SubscribeResponse"}, &resp); err != nil {
		return nil, fmt.Errorf("subscribe: %w", err)
	}
	if resp.EnumerationContext == "" || resp.SubscriptionManager.Address == "" {
		return nil, errors.New("subscribe response is missing its pull context or subscription manager")
	}
	sub := &Subscription{
		EnumerationContext: resp.EnumerationContext,
		Expires:            resp.Expires,
		Manager:            &resp.SubscriptionManager,
	}

	// Try to find SubscriptionId in Selectors
	for _, s := range sub.Manager.Selectors {
		if strings.EqualFold(s.Name, "SubscriptionId") || strings.EqualFold(s.Name, "Identifier") {
			sub.SubscriptionID = s.Value
			break
		}
	}
	// Fallback: Check ReferenceParameters specific field if not in Selectors (some implementations vary)

	return sub, nil
}

func subscriptionDuration(expires time.Duration) string {
	switch {
	case expires%time.Hour == 0:
		return fmt.Sprintf("PT%dH", expires/time.Hour)
	case expires%time.Minute == 0:
		return fmt.Sprintf("PT%dM", expires/time.Minute)
	case expires%time.Second == 0:
		return fmt.Sprintf("PT%dS", expires/time.Second)
	default:
		fraction := strings.TrimRight(fmt.Sprintf("%09d", expires%time.Second), "0")
		return fmt.Sprintf("PT%d.%sS", expires/time.Second, fraction)
	}
}

// Unsubscribe cancels a subscription.
func (c *Client) Unsubscribe(ctx context.Context, sub *Subscription) error {
	if sub.Manager == nil {
		return fmt.Errorf("missing subscription manager endpoint")
	}

	env := NewEnvelope().
		WithAction(ActionUnsubscribe).
		WithTo(sub.Manager.Address). // Send to Manager Address
		WithResourceURI(sub.Manager.ResourceURI).
		WithMessageID("uuid:" + strings.ToUpper(uuid.New().String())).
		WithReplyTo(AddressAnonymous).
		WithSessionID(c.SessionID()).
		WithMaxEnvelopeSize(512000).
		WithOperationTimeout("PT60S")

	// Add Selectors from Manager
	for _, s := range sub.Manager.Selectors {
		env.WithSelector(s.Name, s.Value)
	}

	// Unsubscribe Body
	body := Unsubscribe{
		Wse: NsEventing,
	}
	bodyBytes, err := xml.Marshal(body)
	if err != nil {
		return fmt.Errorf("marshal unsubscribe body: %w", err)
	}
	env.WithBody(bodyBytes)

	_, err = c.sendEnvelope(ctx, env)
	if err != nil {
		return fmt.Errorf("unsubscribe: %w", err)
	}

	return nil
}

// Pull retrieves items (events) from a subscription or enumeration.
func (c *Client) Pull(ctx context.Context, resourceURI string, enumContext string, maxElements int) (*PullResponse, error) {
	// If maxElements is 0, default to something reasonable
	if maxElements <= 0 {
		maxElements = 100
	}

	env := NewEnvelope().
		WithAction(ActionPull).
		WithTo(c.endpoint).
		WithResourceURI(resourceURI).
		WithMessageID("uuid:" + strings.ToUpper(uuid.New().String())).
		WithReplyTo(AddressAnonymous).
		WithSessionID(c.SessionID()).
		WithMaxEnvelopeSize(512000).
		WithOperationTimeout("PT20S")

	// Pull Body
	body := Pull{
		Wsen:               NsEnumeration,
		EnumerationContext: enumContext,
		MaxElements:        maxElements,
		MaxTime:            "PT5S",
	}

	bodyBytes, err := xml.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("marshal pull body: %w", err)
	}
	env.WithBody(bodyBytes)

	var resp PullResponse
	if err := c.receiveEnvelope(ctx, env, xml.Name{Local: "PullResponse"}, &resp); err != nil {
		return nil, fmt.Errorf("pull: %w", err)
	}
	return &resp, nil
}
