package wsman

import (
	"context"
	"encoding/xml"
	"fmt"
	"strings"

	"github.com/google/uuid"
)

func xmlText(v string) string {
	var dst strings.Builder
	_ = xml.EscapeText(&dst, []byte(v))
	return dst.String()
}

// EnumerateShell represents a shell discovered via WSMan Enumerate.
type EnumerateShell struct {
	ResourceURI string
	ShellID     string
	Name        string
	State       string
	Owner       string
}

// enumerateResponse is for parsing WSMan Enumerate response.
type enumerateResponse struct {
	XMLName xml.Name `xml:"Envelope"`
	Body    struct {
		EnumerateResponse *struct {
			Items struct {
				Shells []struct {
					ShellID          []string `xml:"ShellId"`
					ResourceURI      []string `xml:"ResourceUri"`
					ResourceURIUpper []string `xml:"ResourceURI"`
					Name             string   `xml:"Name"`
					State            []string `xml:"State"`
					Owner            []string `xml:"Owner"`
				} `xml:"Shell"`
			} `xml:"Items"`
		} `xml:"EnumerateResponse"`
	} `xml:"Body"`
}

// Enumerate lists available shells on the server.
// Returns a list of shells with their IDs, which can be used for reconnection.
func (c *Client) Enumerate(ctx context.Context) ([]EnumerateShell, error) {
	env := NewEnvelope().
		WithAction(ActionEnumerate).
		WithTo(c.endpoint).
		WithResourceURI(NsShell). // Use shell namespace to enumerate shells
		WithMessageID("uuid:" + strings.ToUpper(uuid.New().String())).
		WithReplyTo(AddressAnonymous).
		WithSessionID(c.SessionID()).
		WithMaxEnvelopeSize(512000).
		WithOperationTimeout("PT60S")

	// Body with OptimizeEnumeration and MaxElements
	body := fmt.Sprintf(`<wsen:Enumerate xmlns:wsen="%s" xmlns:wsman="%s">
  <wsman:OptimizeEnumeration/>
  <wsman:MaxElements>32000</wsman:MaxElements>
</wsen:Enumerate>`, NsEnumeration, NsWsman)
	env.WithBody([]byte(body))

	respBody, err := c.sendEnvelope(ctx, env)
	if err != nil {
		return nil, fmt.Errorf("enumerate: %w", err)
	}

	// Parse response
	var resp enumerateResponse
	if err := xml.Unmarshal(respBody, &resp); err != nil {
		return nil, fmt.Errorf("decode shells enumeration: %w", err)
	}
	if resp.Body.EnumerateResponse == nil {
		return nil, fmt.Errorf("missing shells enumeration response")
	}
	// Convert to EnumerateShell
	var shells []EnumerateShell
	for _, s := range resp.Body.EnumerateResponse.Items.Shells {
		if len(s.ShellID) != 1 || len(s.Owner) > 1 || len(s.State) > 1 ||
			len(s.ResourceURI)+len(s.ResourceURIUpper) > 1 {
			return nil, fmt.Errorf("ambiguous shell identity or state")
		}
		shells = append(shells, EnumerateShell{
			ShellID: s.ShellID[0], Name: s.Name,
			ResourceURI: strings.Join(append(s.ResourceURI, s.ResourceURIUpper...), ""),
			State:       strings.Join(s.State, ""), Owner: strings.Join(s.Owner, ""),
		})
	}

	return shells, nil
}

// EnumerateCommands lists commands (pipelines) for a specific shell.
// This is used to discover disconnected pipelines within a shell.
func (c *Client) EnumerateCommands(ctx context.Context, shellID string) ([]string, error) {
	env := NewEnvelope().
		WithAction(ActionEnumerate).
		WithTo(c.endpoint).
		WithResourceURI(NsShell + "/Command"). // Command resource URI
		WithMessageID("uuid:" + strings.ToUpper(uuid.New().String())).
		WithReplyTo(AddressAnonymous).
		WithSessionID(c.SessionID()).
		WithMaxEnvelopeSize(512000).
		WithOperationTimeout("PT60S")

	// Body with filter by ShellId
	body := fmt.Sprintf(`<wsen:Enumerate xmlns:wsen="%s" xmlns:wsman="%s">
  <wsman:OptimizeEnumeration/>
  <wsman:MaxElements>32000</wsman:MaxElements>
  <wsman:Filter Dialect="http://schemas.dmtf.org/wbem/wsman/1/wsman/SelectorFilter">
    <wsman:SelectorSet>
      <wsman:Selector Name="ShellId">%s</wsman:Selector>
    </wsman:SelectorSet>
  </wsman:Filter>
</wsen:Enumerate>`, NsEnumeration, NsWsman, xmlText(shellID))
	env.WithBody([]byte(body))

	respBody, err := c.sendEnvelope(ctx, env)
	if err != nil {
		return nil, fmt.Errorf("enumerate commands: %w", err)
	}

	// Parse response for CommandId elements
	type commandEnumerateResp struct {
		XMLName xml.Name `xml:"Envelope"`
		Body    struct {
			EnumerateResponse *struct {
				Items struct {
					Commands []struct {
						CommandID string `xml:"CommandId"`
					} `xml:"Command"`
				} `xml:"Items"`
			} `xml:"EnumerateResponse"`
		} `xml:"Body"`
	}

	var resp commandEnumerateResp
	if err := xml.Unmarshal(respBody, &resp); err != nil {
		return nil, fmt.Errorf("decode commands enumeration: %w", err)
	}
	if resp.Body.EnumerateResponse == nil {
		return nil, fmt.Errorf("missing commands enumeration response")
	}
	var commandIDs []string
	for _, cmd := range resp.Body.EnumerateResponse.Items.Commands {
		commandIDs = append(commandIDs, cmd.CommandID)
	}

	return commandIDs, nil
}
