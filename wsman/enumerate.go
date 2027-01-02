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
	ShellID          []string `xml:"http://schemas.microsoft.com/wbem/wsman/1/windows/shell ShellId"`
	ResourceURI      []string `xml:"http://schemas.microsoft.com/wbem/wsman/1/windows/shell ResourceUri"`
	ResourceURIUpper []string `xml:"http://schemas.microsoft.com/wbem/wsman/1/windows/shell ResourceURI"`
	Name             string   `xml:"http://schemas.microsoft.com/wbem/wsman/1/windows/shell Name"`
	State            []string `xml:"http://schemas.microsoft.com/wbem/wsman/1/windows/shell State"`
	Owner            []string `xml:"http://schemas.microsoft.com/wbem/wsman/1/windows/shell Owner"`
}

type enumerationPage struct {
	Context      string           `xml:"http://schemas.xmlsoap.org/ws/2004/09/enumeration EnumerationContext"`
	End          *struct{}        `xml:"http://schemas.xmlsoap.org/ws/2004/09/enumeration EndOfSequence"`
	OptimizedEnd *struct{}        `xml:"http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd EndOfSequence"`
	Items        enumerationItems `xml:"Items"`
}

type enumerationItems struct {
	Shells   []shellItem       `xml:"http://schemas.microsoft.com/wbem/wsman/1/windows/shell Shell"`
	Commands []commandResponse `xml:"http://schemas.microsoft.com/wbem/wsman/1/windows/shell Command"`
	Unknown  *struct{}         `xml:",any"`
}

func (items *enumerationItems) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	// An optimized Enumerate uses wsman:Items, subsequent Pull uses wsen:Items.
	if start.Name.Space != NsWsman && start.Name.Space != NsEnumeration {
		return fmt.Errorf("unexpected namespace for enumeration items")
	}
	type records enumerationItems
	if err := d.DecodeElement((*records)(items), &start); err != nil {
		return err
	}
	if items.Unknown != nil {
		return fmt.Errorf("unknown item in shell or command listing")
	}
	return nil
}

// Enumerate lists available shells on the server.
func (c *Client) Enumerate(ctx context.Context) ([]EnumerateShell, error) {
	var shells []EnumerateShell
	seen := make(map[string]bool)
	err := c.enumerate(ctx, NsShell, "", func(items enumerationItems) error {
		if len(items.Commands) != 0 {
			return fmt.Errorf("command in shell listing")
		}
		for _, s := range items.Shells {
			if len(s.ShellID) != 1 || len(s.Owner) > 1 || len(s.State) > 1 || len(s.ResourceURI)+len(s.ResourceURIUpper) > 1 {
				return fmt.Errorf("ambiguous shell identity or state")
			}
			id := strings.ToUpper(strings.TrimSpace(s.ShellID[0]))
			if id == "" || seen[id] {
				return fmt.Errorf("invalid or duplicate shell ID in enumeration")
			}
			seen[id] = true
			shells = append(shells, EnumerateShell{
				ShellID: s.ShellID[0], Name: s.Name,
				ResourceURI: strings.Join(append(s.ResourceURI, s.ResourceURIUpper...), ""),
				State:       strings.Join(s.State, ""), Owner: strings.Join(s.Owner, ""),
			})
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("enumerate: %w", err)
	}
	return shells, nil
}

// EnumerateCommands lists commands (pipelines) for a specific shell.
func (c *Client) EnumerateCommands(ctx context.Context, shellID string) ([]string, error) {
	if strings.TrimSpace(shellID) == "" {
		return nil, fmt.Errorf("missing shell ID for command listing")
	}
	filter := `<wsman:Filter Dialect="http://schemas.dmtf.org/wbem/wsman/1/wsman/SelectorFilter">
		<wsman:SelectorSet><wsman:Selector Name="ShellId">` + xmlText(shellID) + `</wsman:Selector></wsman:SelectorSet>
	</wsman:Filter>`
	var ids []string
	seen := make(map[string]bool)
	err := c.enumerate(ctx, NsShell+"/Command", filter, func(items enumerationItems) error {
		if len(items.Shells) != 0 {
			return fmt.Errorf("shell in command listing")
		}
		for _, cmd := range items.Commands {
			id, ok := cmd.id()
			if !ok || seen[id] {
				return fmt.Errorf("invalid command ID in enumeration")
			}
			seen[id] = true
			ids = append(ids, id)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("enumerate commands: %w", err)
	}
	return ids, nil
}

func (c *Client) enumerate(ctx context.Context, uri, filter string, visit func(enumerationItems) error) error {
	req := c.newRequest(ActionEnumerate)
	req.WithResourceURI(uri).WithBody([]byte(`<wsen:Enumerate xmlns:wsen="` + NsEnumeration + `" xmlns:wsman="` + NsWsman + `">
		<wsman:OptimizeEnumeration/><wsman:MaxElements>32000</wsman:MaxElements>` + filter + `
	</wsen:Enumerate>`))

	var page enumerationPage
	if err := c.receiveEnvelope(ctx, req, xml.Name{Space: NsEnumeration, Local: "EnumerateResponse"}, &page); err != nil {
		return err
	}

	// Validate each page before pulling again. Reset the decoded items but
	// retain the current context if the server omits its replacement.
	for {
		if err := visit(page.Items); err != nil {
			return err
		}
		if page.done() || page.Context == "" {
			return nil
		}
		page.Items = enumerationItems{}
		if err := c.pull(ctx, uri, page.Context, PullOptions{}, &page); err != nil {
			return fmt.Errorf("pull: %w", err)
		}
		if !page.done() && page.count() == 0 {
			return fmt.Errorf("enumeration pull returned no items or end marker")
		}
	}
}

func (p *enumerationPage) done() bool {
	return p.OptimizedEnd != nil || p.End != nil
}

func (p *enumerationPage) count() int {
	return len(p.Items.Shells) + len(p.Items.Commands)
}
