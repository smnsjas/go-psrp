package wsman

import (
	"bytes"
	"cmp"
	"context"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"maps"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strconv"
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
	options   RequestOptions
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

// Estimated space for the opening and closing rsp:Send tags.
const sendWrapOverhead = 100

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
	ExitCode     int  // -1 if the final response omitted the exit code.
	Done         bool // The server reported completion, even without an exit code.

	// ExitCodeMissing distinguishes a missing final status from a real -1.
	// A transport setting Done and ExitCode alone supplies a known status.
	ExitCodeMissing bool
}

// Completed reports whether the command finished. It also recognizes
// transports that set only the textual state.
func (r *ReceiveResult) Completed() bool {
	return r.Done || r.CommandState == NsShell+"/CommandState/Done" || r.CommandState == "Done"
}

// ExitStatus reports the final exit code and whether the server supplied it.
// A running command can have a provisional exit code, which is ignored.
func (r *ReceiveResult) ExitStatus() (int, bool) {
	return r.ExitCode, r.Done && !r.ExitCodeMissing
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
	// encoding/xml silently replaces invalid characters. Do not start a shell
	// with a different environment or directory than the caller supplied.
	if !validXMLText(workingDirectory) {
		return nil, errors.New("invalid WinRS working directory")
	}
	for name, value := range environment {
		if strings.TrimSpace(name) == "" || strings.ContainsRune(name, '=') || !validXMLText(name) || !validXMLText(value) {
			return nil, errors.New("invalid WinRS environment variable")
		}
	}
	return c.create(ctx, ResourceURIWinRS, options, "", workingDirectory, environment)
}

func validXMLText(s string) bool {
	return utf8.ValidString(s) && strings.IndexFunc(s, func(r rune) bool {
		return (r < ' ' && r != '\t' && r != '\n' && r != '\r') || r == 0xfffe || r == 0xffff
	}) < 0
}

func (c *Client) create(ctx context.Context, resourceURI string, options map[string]string, creationXML, workingDirectory string, environment map[string]string) (*EndpointReference, error) {
	env := c.newRequest(ActionCreate)
	env.WithResourceURI(resourceURI).WithShellNamespace()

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
	env.WithBody(body)
	if err := c.receiveEnvelope(ctx, env, xml.Name{Space: NsTransfer, Local: "ResourceCreated"}, &resp); err != nil {
		return nil, fmt.Errorf("create shell: %w", err)
	}
	epr := &EndpointReference{
		Address:     resp.Address,
		ResourceURI: resp.ReferenceParameters.ResourceURI,
		Selectors:   resp.ReferenceParameters.SelectorSet.Selectors,
	}
	if epr.ShellID() == "" {
		return nil, errors.New("create shell: expected one non-empty ShellId selector")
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
// For PSRP, pass the pipeline GUID and its first base64-encoded fragment.
// For WinRS, pass the executable and command-line arguments.
func (c *Client) Command(ctx context.Context, epr *EndpointReference, commandID, arguments string) (string, error) {
	if arguments == "" {
		return c.command(ctx, epr, commandID, nil)
	}
	return c.command(ctx, epr, commandID, []string{arguments})
}

// CommandArgs starts a WinRS command with one Arguments element per argument
// (MS-WSMV 2.2.4.7). Shell quoting remains the caller's responsibility.
func (c *Client) CommandArgs(ctx context.Context, epr *EndpointReference, executable string, args ...string) (string, error) {
	if epr.ResourceURI != ResourceURIWinRS {
		return "", errors.New("CommandArgs requires a WinRS shell")
	}
	return c.command(ctx, epr, executable, args)
}

func (c *Client) command(ctx context.Context, epr *EndpointReference, commandID string, arguments []string) (string, error) {
	env := c.shellRequest(ActionCommand, epr)

	payload := struct {
		XMLName   xml.Name `xml:"rsp:CommandLine"`
		CommandID string   `xml:"CommandId,attr,omitempty"`
		Command   string   `xml:"rsp:Command"`
		Arguments []string `xml:"rsp:Arguments"`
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
	env.WithBody(body)
	if err := c.receiveEnvelope(ctx, env, xml.Name{Space: NsShell, Local: "CommandResponse"}, &resp); err != nil {
		return "", fmt.Errorf("create command: %w", err)
	}
	id, ok := resp.id()
	if !ok {
		return "", errors.New("command response is missing a valid command ID")
	}
	return id, nil
}

// Send sends data to a command's input stream.
func (c *Client) Send(ctx context.Context, epr *EndpointReference, commandID, stream string, data []byte) error {
	size := sendWrapOverhead + streamOverhead + base64.StdEncoding.EncodedLen(len(data))
	return c.sendStreamBatch(ctx, epr, commandID, stream, [][]byte{data}, size)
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

	batch := make([][]byte, 0, min(len(dataSlices), maxStreams))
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

	if !validStreamName(stream) {
		return errors.New("send: invalid stream name")
	}
	if (commandID != "" || epr.ResourceURI == ResourceURIWinRS) && !ValidCommandID(commandID) {
		return errors.New("send: invalid command ID")
	}
	env := c.shellRequest(ActionSend, epr)

	// All fragments in a batch target the same command and stream. Build
	// the opening tag once and append each whole fragment directly to the XML.
	open := `<rsp:Stream Name="` + xmlText(stream) + `"`
	if commandID != "" {
		open += ` CommandId="` + xmlText(commandID) + `"`
	}
	open += ">"
	body := make([]byte, 0, estimatedSize)
	body = append(body, `<rsp:Send xmlns:rsp="`+NsShell+`">`...)
	for _, data := range dataSlices {
		body = append(body, "\n  "...)
		body = append(body, open...)
		body = base64.StdEncoding.AppendEncode(body, data)
		body = append(body, "</rsp:Stream>"...)
	}
	body = append(body, "\n</rsp:Send>"...)
	env.WithBody(body)
	var resp struct {
		Desired []streamBlock `xml:"http://schemas.microsoft.com/wbem/wsman/1/windows/shell DesiredStream"`
	}
	if err := c.receiveEnvelope(ctx, env, xml.Name{Space: NsShell, Local: "SendResponse"}, &resp); err != nil {
		return fmt.Errorf("send: %w", err)
	}
	// DesiredStream is an optional hint for subsequent input. It cannot
	// redirect this request or acknowledge a different command.
	if len(resp.Desired) > 1 {
		return errors.New("send: multiple desired streams")
	}
	if len(resp.Desired) == 1 {
		hint := resp.Desired[0]
		if !validStreamName(hint.Name) || (hint.CommandID != "" && hint.CommandID != commandID) {
			return errors.New("send: invalid desired stream")
		}
	}
	return nil
}

// A StreamName is one token in the advertised stream list (MS-WSMV 2.2.5.7).
func validStreamName(s string) bool {
	return s != "" && !strings.ContainsAny(s, " \t\r\n") && validXMLText(s)
}

var errNoContent = errors.New("missing SOAP envelope (HTTP 204)")

// Receive retrieves output from a command's output streams.
func (c *Client) Receive(ctx context.Context, epr *EndpointReference, commandID string) (*ReceiveResult, error) {
	if commandID != "" && !ValidCommandID(commandID) {
		return nil, errors.New("receive: invalid command ID")
	}
	result, err := c.receive(ctx, epr, commandID)
	// After Connect, Windows can answer the first shell poll with HTTP 204
	// before APPLICATION_PRIVATE_DATA is ready. Allow one fresh poll only.
	if commandID == "" && epr.ResourceURI != ResourceURIWinRS && errors.Is(err, errNoContent) {
		return c.receive(ctx, epr, commandID)
	}
	return result, err
}

func (c *Client) receive(ctx context.Context, epr *EndpointReference, commandID string) (*ReceiveResult, error) {
	env := c.shellRequest(ActionReceive, epr)
	env.WithOption("WSMAN_CMDSHELL_OPTION_KEEPALIVE", xmlTrue)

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
	env.WithBody(body)
	if err := c.receiveEnvelope(ctx, env, xml.Name{Space: NsShell, Local: "ReceiveResponse"}, &resp); err != nil {
		var fault *Fault
		if errors.As(err, &fault) && fault.IsTimeout() {
			return &ReceiveResult{}, nil
		}
		return nil, fmt.Errorf("receive: %w", err)
	}

	// MS-PSRP 3.1.5.3.8 discards the entire response, including command
	// state, if any stream is not stdout. WinRS also carries stderr.
	for _, stream := range resp.Streams {
		if stream.Name != shellStreamStdout && (streamNames != winRSOutputStreams || stream.Name != shellStreamStderr) {
			return nil, errors.New("receive: unexpected output stream")
		}
	}
	return resp.result(commandID)
}

// Reject a conflicting target before exposing any output or exit status.
func (resp *receiveResponse) result(commandID string) (*ReceiveResult, error) {
	result, err := resp.commandResult(commandID)
	if err != nil {
		return nil, err
	}
	var decodeErrors []error
	for _, stream := range resp.Streams {
		// An omitted CommandId targets the shell (MS-WSMV 2.2.4.40).
		// An empty poll can lack a target and carries no output to route.
		if stream.CommandID == "" && len(bytes.Trim(stream.Content, " \t\r\n")) == 0 {
			continue
		}
		if stream.CommandID != commandID {
			return nil, errors.New("receive: stream does not match the requested target")
		}
		var dst *[]byte
		switch stream.Name {
		case shellStreamStdout:
			dst = &result.Stdout
		case shellStreamStderr:
			dst = &result.Stderr
		default:
			continue
		}
		decoded, err := appendXMLBase64(*dst, stream.Content)
		if err != nil {
			decodeErrors = append(decodeErrors, &StreamDecodeError{
				Stream: stream.Name, CommandID: commandID, Err: err,
			})
			continue
		}
		*dst = decoded
	}

	return result, errors.Join(decodeErrors...)
}

// State determines completion. ExitCode is optional and can be provisional
// while the command is running (MS-WSMV 2.2.4.9 and 3.1.4.14).
func (resp *receiveResponse) commandResult(commandID string) (*ReceiveResult, error) {
	if len(resp.States) == 0 {
		return &ReceiveResult{}, nil
	}
	if len(resp.States) != 1 {
		return nil, errors.New("receive: multiple command states")
	}
	state := resp.States[0]
	if state.CommandID != commandID {
		return nil, errors.New("receive: command state does not match the requested target")
	}
	if state.State == "" {
		return nil, errors.New("receive: missing command state value")
	}

	result := &ReceiveResult{CommandState: state.State}
	result.Done = result.Completed()
	switch len(state.ExitCodes) {
	case 0:
		if result.Done {
			result.ExitCode, result.ExitCodeMissing = -1, true
		}
	case 1:
		code, err := strconv.Atoi(strings.TrimSpace(state.ExitCodes[0]))
		if err != nil {
			return nil, errors.New("receive: invalid exit code")
		}
		if result.Done {
			result.ExitCode = code
		}
	default:
		return nil, errors.New("receive: multiple exit codes")
	}
	return result, nil
}

// XML Schema base64Binary also allows spaces and tabs. Go already accepts
// CR and LF, so keep the common path to one pass over the encoded bytes.
func appendXMLBase64(dst, src []byte) ([]byte, error) {
	data, err := base64.StdEncoding.AppendDecode(dst, src)
	if err == nil || !bytes.ContainsAny(src, " \t") {
		return data, err
	}
	src = bytes.Map(func(r rune) rune {
		if r == ' ' || r == '\t' {
			return -1
		}
		return r
	}, src)
	// Discard any partially decoded bytes while keeping the allocation.
	return base64.StdEncoding.AppendDecode(data[:len(dst)], src)
}

// Signal targets a command, or the shell itself when commandID is empty.
func (c *Client) Signal(ctx context.Context, epr *EndpointReference, commandID, code string) error {
	if commandID != "" && !ValidCommandID(commandID) {
		return errors.New("signal: invalid command ID")
	}
	if !validSignalCode(code) {
		return errors.New("signal: invalid signal URI")
	}
	env := c.shellRequest(ActionSignal, epr)
	// MS-PSRP 3.1.5.3.9 requires the attribute to be absent for a pool.
	target := ""
	if commandID != "" {
		target = ` CommandId="` + xmlText(commandID) + `"`
	}
	env.WithBody([]byte(`<rsp:Signal xmlns:rsp="` + NsShell + `"` + target + `>
  <rsp:Code>` + xmlText(code) + `</rsp:Code>
</rsp:Signal>`))

	err := c.receiveEnvelope(ctx, env, xml.Name{Space: NsShell, Local: "SignalResponse"}, &struct{}{})
	if err != nil {
		return fmt.Errorf("signal: %w", err)
	}

	return nil
}

func validSignalCode(code string) bool {
	switch code {
	// PowerShell uses crtl_c on the wire, MS-WSMV 2.2.5.6 lists ctrl_c.
	case SignalCtrlC, SignalCtrlBreak, SignalTerminate, "powershell/signal/ctrl_c", "powershell/signal/crtl_c":
		return true
	default:
		// Custom shell providers can define additional signal URIs.
		u, err := url.Parse(code)
		return err == nil && u.IsAbs() && validXMLText(code) && !strings.ContainsRune(code, ' ')
	}
}

// Delete deletes a shell.
func (c *Client) Delete(ctx context.Context, epr *EndpointReference) error {
	env := c.shellRequest(ActionDelete, epr)

	err := c.sendEnvelope(ctx, env)
	if err != nil {
		return fmt.Errorf("delete shell: %w", err)
	}

	return nil
}

func (c *Client) sendEnvelope(ctx context.Context, req *request) error {
	return c.receiveEnvelope(ctx, req, xml.Name{}, nil)
}

func (c *Client) receiveEnvelope(ctx context.Context, req *request, expected xml.Name, out any) error {
	body, err := req.Marshal()
	if err != nil {
		return fmt.Errorf("marshal envelope: %w", err)
	}
	limit := req.Header.MaxEnvelopeSize.Value
	if len(body) > limit {
		return fmt.Errorf("SOAP envelope size %d exceeds %d bytes", len(body), limit)
	}

	// MS-WSMV 3.2.4.1 adds NetworkDelayms to each operation's server budget.
	// An earlier caller deadline or HTTP timeout still wins.
	ctx, cancel := context.WithTimeout(ctx, req.timeout+c.options.networkDelay())
	defer cancel()
	respBody, status, postErr := c.transport.PostWithStatus(ctx, c.endpoint, body)
	if status == http.StatusNoContent && req.Header.Action.Value == ActionReceive && postErr == nil && len(respBody) == 0 {
		return errNoContent
	}
	if len(respBody) > limit {
		return fmt.Errorf("%w: SOAP envelope exceeds %d bytes", transport.ErrResponseTooLarge, limit)
	}
	return req.checkSOAPResponse(respBody, postErr, expected, out)
}

func (req *request) checkSOAPResponse(data []byte, postErr error, expected xml.Name, out any) error {
	if postErr != nil {
		// Only a SOAP fault can give a more specific error than the HTTP status.
		out = nil
	}
	fault, err := decodeSOAPResponse(data, req.Header, expected, out)
	if fault != nil {
		return fault
	}
	if postErr != nil {
		return postErr
	}
	return err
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
	Address             string `xml:"http://schemas.xmlsoap.org/ws/2004/08/addressing Address"`
	ReferenceParameters struct {
		ResourceURI string `xml:"http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd ResourceURI"`
		SelectorSet struct {
			Selectors []Selector `xml:"http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd Selector"`
		} `xml:"http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd SelectorSet"`
	} `xml:"http://schemas.xmlsoap.org/ws/2004/08/addressing ReferenceParameters"`
}

type commandResponse struct {
	CommandIDs []string `xml:"http://schemas.microsoft.com/wbem/wsman/1/windows/shell CommandId"`
}

func (r commandResponse) id() (string, bool) {
	if len(r.CommandIDs) != 1 || !ValidCommandID(r.CommandIDs[0]) {
		return "", false
	}
	return r.CommandIDs[0], true
}

// SendResponse and ReceiveResponse share StreamType (MS-WSMV 2.2.4.40).
// End and EndUnit delimit data, never command completion. Accept End on a
// shell reply for compatibility with the example in section 4.8.4.
type streamBlock struct {
	Name      string       `xml:"Name,attr"`
	CommandID string       `xml:"CommandId,attr"`
	End       streamMarker `xml:"End,attr"`
	EndUnit   streamMarker `xml:"EndUnit,attr"`
	Content   []byte       `xml:",chardata"`
}

type streamMarker bool

func (m *streamMarker) UnmarshalXMLAttr(attr xml.Attr) error {
	v, err := parseXMLBool(attr.Value)
	if err != nil {
		return fmt.Errorf("stream %s marker: %w", attr.Name.Local, err)
	}
	*m = streamMarker(v)
	return nil
}

// XML Schema booleans have a narrower spelling than Go's strconv.ParseBool.
func parseXMLBool(text string) (bool, error) {
	switch strings.Trim(text, " \t\r\n") {
	case xmlTrue, "1":
		return true, nil
	case "false", "0":
		return false, nil
	default:
		return false, errors.New("invalid XML boolean")
	}
}

type receiveResponse struct {
	Streams []streamBlock `xml:"http://schemas.microsoft.com/wbem/wsman/1/windows/shell Stream"`
	States  []struct {
		CommandID string   `xml:"CommandId,attr"`
		State     string   `xml:"State,attr"`
		ExitCodes []string `xml:"http://schemas.microsoft.com/wbem/wsman/1/windows/shell ExitCode"`
	} `xml:"http://schemas.microsoft.com/wbem/wsman/1/windows/shell CommandState"`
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
	env := c.shellRequest(ActionDisconnect, epr)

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

	err = c.sendEnvelope(ctx, env)
	return err
}

// Reconnect resumes a shell on the default PowerShell endpoint.
func (c *Client) Reconnect(ctx context.Context, shellID string) error {
	return c.ReconnectWithResourceURI(ctx, shellID, ResourceURIPowerShell)
}

// ReconnectWithResourceURI resumes a shell using its original resource URI.
// The caller must still hold the shell's protocol state (MS-WSMV 3.1.4.16).
func (c *Client) ReconnectWithResourceURI(ctx context.Context, shellID, resourceURI string) error {
	if shellID == "" || resourceURI == "" {
		return errors.New("invalid reconnect target")
	}
	env := c.newRequest(ActionReconnect)
	env.WithResourceURI(resourceURI).WithShellNamespace().WithSelector("ShellId", shellID)
	if err := c.sendEnvelope(ctx, env); err != nil {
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

func (c *Client) connectEnvelope(shellID, resourceURI string) *request {
	env := c.newRequest(ActionConnect)
	env.WithResourceURI(resourceURI).WithShellNamespace().
		WithOptionMustComply("ProtocolVersion", "2.2").
		WithSelector("ShellId", shellID)
	return env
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
	env := c.connectEnvelope(shellID, resourceURI)
	env.WithBody(body)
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
		ConnectResponseXML [][]byte `xml:"http://schemas.microsoft.com/powershell connectResponseXml"`
	}
	env.WithBody(body)
	if err := c.receiveEnvelope(ctx, env, xml.Name{Space: NsShell, Local: connectResponseElement}, &resp); err != nil {
		return nil, fmt.Errorf("connect: %w", err)
	}
	if len(resp.ConnectResponseXML) != 1 {
		return nil, errors.New("expected one connectResponseXml payload")
	}
	data, err := appendXMLBase64(nil, resp.ConnectResponseXML[0])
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
	env := c.newRequest(ActionSubscribe)
	env.WithResourceURI(resourceURI)

	// Subscribe Body
	body := Subscribe{
		Wse: NsEventing,
		Delivery: Delivery{
			Mode: DeliveryModePull,
		},
		Expires: xmlDuration(expires),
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

	var resp struct {
		SubscriptionManager managerReply `xml:"http://schemas.xmlsoap.org/ws/2004/08/eventing SubscriptionManager"`
		Expires             string       `xml:"http://schemas.xmlsoap.org/ws/2004/08/eventing Expires"`
		EnumerationContext  string       `xml:"http://schemas.xmlsoap.org/ws/2004/09/enumeration EnumerationContext"`
	}
	if err := c.receiveEnvelope(ctx, env, xml.Name{Space: NsEventing, Local: "SubscribeResponse"}, &resp); err != nil {
		return nil, fmt.Errorf("subscribe: %w", err)
	}
	if strings.TrimSpace(resp.EnumerationContext) == "" || strings.TrimSpace(resp.SubscriptionManager.Address) == "" {
		return nil, errors.New("subscribe response is missing its pull context or subscription manager")
	}
	sub := resp.SubscriptionManager.subscription(resourceURI)
	sub.EnumerationContext = resp.EnumerationContext
	sub.Expires = resp.Expires
	return sub, nil
}

func xmlDuration(expires time.Duration) string {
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
	if sub == nil || sub.Manager == nil {
		return fmt.Errorf("missing subscription manager endpoint")
	}

	env := c.newRequest(ActionUnsubscribe)
	env.WithTo(sub.Manager.Address)
	if uri := strings.TrimSpace(sub.Manager.ResourceURI); uri != "" {
		env.WithResourceURI(uri)
	}
	switch sub.IdentifierNamespace {
	case NsEventing:
		env.Header.EventIdentifier = sub.SubscriptionID
	case NsWsman:
		env.Header.WSManIdentifier = sub.SubscriptionID
	}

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

	err = c.sendEnvelope(ctx, env)
	if err != nil {
		return fmt.Errorf("unsubscribe: %w", err)
	}

	return nil
}

// PullOptions sets the server-side limits for one enumeration or event Pull.
// The request context and HTTP timeout can end the request earlier.
type PullOptions struct {
	MaxElements      int           // Requested items per response. Zero selects 100.
	MaxTime          time.Duration // Time to collect items. Zero selects 5 seconds.
	OperationTimeout time.Duration // WSMan operation header. Zero selects 20 seconds.
}

// Validate checks the requested limits with the default network delay.
func (o PullOptions) Validate() error {
	return RequestOptions{}.ValidatePull(o)
}

// ValidatePull checks the limits of a single Pull, including the configured
// network delay. Use it before opening a subscription with a custom Pull timer.
func (o RequestOptions) ValidatePull(pull PullOptions) error {
	if pull.MaxElements < 0 || pull.MaxTime < 0 || pull.OperationTimeout < 0 {
		return errors.New("WSMan Pull limits must be nonnegative")
	}
	if uint64(pull.MaxElements) > math.MaxUint32 {
		return errors.New("WSMan Pull element count exceeds the protocol limit")
	}
	return o.validateTimer(cmp.Or(pull.OperationTimeout, defaultPullTimeout))
}

// Pull retrieves items from a subscription or enumeration. Nonpositive
// maxElements retains the historical default of 100.
func (c *Client) Pull(ctx context.Context, resourceURI string, enumContext string, maxElements int) (*PullResponse, error) {
	return c.PullWithOptions(ctx, resourceURI, enumContext, PullOptions{MaxElements: max(0, maxElements)})
}

// PullWithOptions retrieves one batch without changing the client's other requests.
func (c *Client) PullWithOptions(ctx context.Context, resourceURI, enumContext string, opts PullOptions) (*PullResponse, error) {
	if err := c.options.ValidatePull(opts); err != nil {
		return nil, err
	}

	var resp PullResponse
	if err := c.pull(ctx, resourceURI, enumContext, opts, &resp); err != nil {
		return nil, fmt.Errorf("pull: %w", err)
	}
	return &resp, nil
}

// Eventing returns raw items while shell discovery decodes typed items in place.
func (c *Client) pull(ctx context.Context, resourceURI, enumContext string, opts PullOptions, out any) error {
	env := c.newRequest(ActionPull)
	env.WithResourceURI(resourceURI)
	if opts.OperationTimeout > 0 {
		env.setTimeout(opts.OperationTimeout)
	}

	// Pull Body
	body := Pull{
		Wsen:               NsEnumeration,
		EnumerationContext: enumContext,
		MaxElements:        cmp.Or(opts.MaxElements, 100),
		MaxTime:            xmlDuration(cmp.Or(opts.MaxTime, 5*time.Second)),
	}

	bodyBytes, err := xml.Marshal(body)
	if err != nil {
		return fmt.Errorf("marshal pull body: %w", err)
	}
	env.WithBody(bodyBytes)
	return c.receiveEnvelope(ctx, env, xml.Name{Space: NsEnumeration, Local: "PullResponse"}, out)
}
