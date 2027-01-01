package wsman

import (
	"context"
	"encoding/xml"
	"fmt"
	"strings"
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

type shellItem struct {
	ShellID          []string `xml:"ShellId"`
	ResourceURI      []string `xml:"ResourceUri"`
	ResourceURIUpper []string `xml:"ResourceURI"`
	Name             string   `xml:"Name"`
	State            []string `xml:"State"`
	Owner            []string `xml:"Owner"`
}

type enumerationPage struct {
	Context  string      `xml:"EnumerationContext"`
	End      *struct{}   `xml:"EndOfSequence"`
	Shells   []shellItem `xml:"Items>Shell"`
	Commands []struct {
		ID string `xml:"CommandId"`
	} `xml:"Items>Command"`
}

// Enumerate lists available shells on the server.
func (c *Client) Enumerate(ctx context.Context) ([]EnumerateShell, error) {
	page, err := c.enumerate(ctx, NsShell, "")
	if err != nil {
		return nil, fmt.Errorf("enumerate: %w", err)
	}
	var shells []EnumerateShell
	for _, s := range page.Shells {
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
func (c *Client) EnumerateCommands(ctx context.Context, shellID string) ([]string, error) {
	filter := `<wsman:Filter Dialect="http://schemas.dmtf.org/wbem/wsman/1/wsman/SelectorFilter">
		<wsman:SelectorSet><wsman:Selector Name="ShellId">` + xmlText(shellID) + `</wsman:Selector></wsman:SelectorSet>
	</wsman:Filter>`
	page, err := c.enumerate(ctx, NsShell+"/Command", filter)
	if err != nil {
		return nil, fmt.Errorf("enumerate commands: %w", err)
	}
	var ids []string
	for _, cmd := range page.Commands {
		if !ValidCommandID(cmd.ID) {
			return nil, fmt.Errorf("invalid command ID in enumeration")
		}
		ids = append(ids, cmd.ID)
	}
	return ids, nil
}

func (c *Client) enumerate(ctx context.Context, uri, filter string) (*enumerationPage, error) {
	req := c.newRequest(ActionEnumerate)
	req.WithResourceURI(uri).WithBody([]byte(`<wsen:Enumerate xmlns:wsen="` + NsEnumeration + `" xmlns:wsman="` + NsWsman + `">
		<wsman:OptimizeEnumeration/><wsman:MaxElements>32000</wsman:MaxElements>` + filter + `
	</wsen:Enumerate>`))

	var page enumerationPage
	if err := c.receiveEnvelope(ctx, req, xml.Name{Local: "EnumerateResponse"}, &page); err != nil {
		return nil, err
	}

	// OptimizeEnumeration can return all, some or none of the items. Decode
	// each Pull into the same slices (encoding/xml appends), retaining the
	// previous context when the server omits a replacement.
	for page.End == nil && page.Context != "" {
		before := len(page.Shells) + len(page.Commands)
		if err := c.pull(ctx, uri, page.Context, PullOptions{}, &page); err != nil {
			return nil, fmt.Errorf("pull: %w", err)
		}
		if page.End == nil && len(page.Shells)+len(page.Commands) == before {
			return nil, fmt.Errorf("enumeration pull returned no items or end marker")
		}
	}
	return &page, nil
}
