package wsman

import (
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/smnsjas/go-psrp/wsman/transport"
)

// Use complete envelopes to exercise both optimized and ordinary enumeration.
func enumerationClient(t *testing.T, uri string, replies ...string) *Client {
	t.Helper()
	tr := transport.NewHTTPTransport()
	tr.Client().Transport = &MockTransport{RoundTripFunc: func(req *http.Request) (*http.Response, error) {
		defer func() { _ = req.Body.Close() }()
		b, err := io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}
		if len(replies) == 0 {
			t.Fatal("unexpected request after enumeration ended")
		}
		for _, option := range []string{"FaultTo", "RequestEPR", "RequestTotalItemsCountEstimate", "PolymorphismMode"} {
			if strings.Contains(string(b), option) {
				t.Errorf("unexpected enumeration option %s", option)
			}
		}
		reply := replies[0]
		replies = replies[1:]
		if !strings.Contains(string(b), ">"+uri+"</w:ResourceURI>") {
			t.Fatalf("wrong resource URI: %s", b)
		}
		if strings.HasPrefix(reply, "<n:PullResponse") {
			if !strings.Contains(string(b), ActionPull) || !strings.Contains(string(b), "<wsen:EnumerationContext>next&amp;page</wsen:EnumerationContext>") {
				t.Fatalf("missing Pull or escaped context: %s", b)
			}
		}
		body := `<s:Envelope xmlns:s="` + NsSoap + `" xmlns:rsp="` + NsShell + `" xmlns:w="` + NsWsman + `" xmlns:n="` + NsEnumeration + `"><s:Body>` + reply + `</s:Body></s:Envelope>`
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
	}}
	t.Cleanup(func() { _ = tr.Close() })
	return NewClient("https://example.test/wsman", tr)
}

const nextContext = `<n:EnumerationContext>next&amp;page</n:EnumerationContext>`

func TestEnumerateShellPages(t *testing.T) {
	c := enumerationClient(t, NsShell,
		`<n:EnumerateResponse>`+nextContext+`<w:Items><rsp:Shell><rsp:ShellId>A</rsp:ShellId></rsp:Shell></w:Items></n:EnumerateResponse>`,
		`<n:PullResponse><n:Items><rsp:Shell><rsp:ShellId>B</rsp:ShellId><rsp:Owner>owner</rsp:Owner></rsp:Shell></n:Items><n:EndOfSequence/></n:PullResponse>`)
	got, err := c.Enumerate(t.Context())
	if err != nil || len(got) != 2 || got[0].ShellID != "A" || got[1].ShellID != "B" || got[1].Owner != "owner" {
		t.Fatalf("shells = %+v, err = %v", got, err)
	}
}

func TestEnumerateCommandsPull(t *testing.T) {
	c := enumerationClient(t, NsShell+"/Command",
		`<n:EnumerateResponse>`+nextContext+`</n:EnumerateResponse>`,
		`<n:PullResponse>`+nextContext+`<n:Items><rsp:Command><rsp:CommandId>one</rsp:CommandId></rsp:Command></n:Items></n:PullResponse>`,
		`<n:PullResponse><n:Items><rsp:Command><rsp:CommandId>two</rsp:CommandId></rsp:Command></n:Items><n:EndOfSequence/></n:PullResponse>`)
	got, err := c.EnumerateCommands(t.Context(), "shell")
	if err != nil || !slices.Equal(got, []string{"one", "two"}) {
		t.Fatalf("commands = %v, err = %v", got, err)
	}
}

func TestEnumerateRejectsPartialListing(t *testing.T) {
	c := enumerationClient(t, NsShell,
		`<n:EnumerateResponse>`+nextContext+`<w:Items><rsp:Shell><rsp:ShellId>A</rsp:ShellId></rsp:Shell></w:Items></n:EnumerateResponse>`,
		`<s:Fault><s:Code><s:Value>s:Sender</s:Value><s:Subcode><s:Value>n:InvalidEnumerationContext</s:Value></s:Subcode></s:Code><s:Reason><s:Text>expired</s:Text></s:Reason></s:Fault>`)
	got, err := c.Enumerate(t.Context())
	var fault *Fault
	if got != nil || !errors.As(err, &fault) || !fault.IsInvalidEnumerationContext() {
		t.Fatalf("partial result = %+v, err = %v", got, err)
	}
}

func TestEnumerateCommandIdentity(t *testing.T) {
	const first = `<n:EnumerateResponse>` + nextContext + `<w:Items><rsp:Command><rsp:CommandId>job</rsp:CommandId></rsp:Command></w:Items></n:EnumerateResponse>`
	for _, tc := range []struct {
		name, item string
		valid      bool
	}{
		{"case sensitive", `<rsp:Command><rsp:CommandId>Job</rsp:CommandId></rsp:Command>`, true},
		{"duplicate across pages", `<rsp:Command><rsp:CommandId>job</rsp:CommandId></rsp:Command>`, false},
		{"multiple IDs", `<rsp:Command><rsp:CommandId>a</rsp:CommandId><rsp:CommandId>b</rsp:CommandId></rsp:Command>`, false},
		{"wrong namespace", `<n:Command><n:CommandId>other</n:CommandId></n:Command>`, false},
		{"foreign ID", `<rsp:Command><n:CommandId>other</n:CommandId></rsp:Command>`, false},
		{"wrong resource", `<rsp:Shell><rsp:ShellId>shell</rsp:ShellId></rsp:Shell>`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := enumerationClient(t, NsShell+"/Command", first,
				`<n:PullResponse><n:Items>`+tc.item+`</n:Items><n:EndOfSequence/></n:PullResponse>`)
			ids, err := c.EnumerateCommands(t.Context(), "shell")
			if tc.valid {
				if err != nil || !slices.Equal(ids, []string{"job", "Job"}) {
					t.Fatalf("ids = %v, error = %v", ids, err)
				}
			} else if err == nil || ids != nil {
				t.Fatalf("unexpected inventory %v, error = %v", ids, err)
			}
		})
	}
}

func TestEnumerateResponseNamespaces(t *testing.T) {
	for _, reply := range []string{
		`<w:EnumerateResponse><w:Items/></w:EnumerateResponse>`,
		`<n:EnumerateResponse><s:Items/></n:EnumerateResponse>`,
		`<n:EnumerateResponse><w:Items><rsp:Shell><n:ShellId>a</n:ShellId></rsp:Shell></w:Items></n:EnumerateResponse>`,
	} {
		c := enumerationClient(t, NsShell, reply)
		if shells, err := c.Enumerate(t.Context()); err == nil || shells != nil {
			t.Fatalf("accepted wrong namespace in %s", reply)
		}
	}
	c := enumerationClient(t, NsShell, `<n:EnumerateResponse>`+nextContext+`<w:Items/><w:EndOfSequence/></n:EnumerateResponse>`)
	if shells, err := c.Enumerate(t.Context()); err != nil || len(shells) != 0 {
		t.Fatalf("optimized end marker: shells = %v, err = %v", shells, err)
	}
}

func TestEnumerateRejectsRepeatedPage(t *testing.T) {
	// No end marker or third response. The client must reject the duplicate
	// before requesting another page, even if the context never changes.
	const shell = `<rsp:Shell><rsp:ShellId>A</rsp:ShellId></rsp:Shell>`
	const command = `<rsp:Command><rsp:CommandId>job</rsp:CommandId></rsp:Command>`
	first := func(items string) string {
		return `<n:EnumerateResponse>` + nextContext + `<w:Items>` + items + `</w:Items></n:EnumerateResponse>`
	}
	pull := func(items string) string {
		return `<n:PullResponse>` + nextContext + `<n:Items>` + items + `</n:Items></n:PullResponse>`
	}
	for _, replies := range [][]string{
		{first(shell + shell)},
		{first(shell), pull(shell)},
		{first(shell), pull(`<rsp:Shell><rsp:ShellId>a</rsp:ShellId></rsp:Shell>`)},
		{first(shell), pull(command)},
	} {
		c := enumerationClient(t, NsShell, replies...)
		if shells, err := c.Enumerate(t.Context()); err == nil || shells != nil {
			t.Fatalf("invalid shell page returned %v, error = %v", shells, err)
		}
	}
	for _, replies := range [][]string{
		{first(command + command)},
		{first(command), pull(command)},
		{first(command), pull(shell)},
	} {
		c := enumerationClient(t, NsShell+"/Command", replies...)
		if ids, err := c.EnumerateCommands(t.Context(), "shell"); err == nil || ids != nil {
			t.Fatalf("invalid command page returned %v, error = %v", ids, err)
		}
	}
}
