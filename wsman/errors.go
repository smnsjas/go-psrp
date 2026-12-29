package wsman

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strings"
)

// Fault represents a WSMan SOAP fault.
type Fault struct {
	// Code is the SOAP fault code (e.g., "s:Sender", "s:Receiver").
	Code string

	// Subcode is the WSMan-specific subcode (e.g., "w:InvalidSelectors").
	Subcode string

	// Reason is the human-readable fault reason.
	Reason string

	// WSManCode is the numeric WSMan error code.
	WSManCode int

	// Machine is the machine that generated the fault.
	Machine string

	// Message is the WSMan fault message.
	Message string
}

// Error implements the error interface.
func (f *Fault) Error() string {
	var parts []string
	if f.Code != "" {
		parts = append(parts, f.Code)
	}
	if f.Subcode != "" {
		parts = append(parts, f.Subcode)
	}
	if f.Reason != "" {
		parts = append(parts, f.Reason)
	}
	if f.WSManCode != 0 {
		parts = append(parts, fmt.Sprintf("code=%d", f.WSManCode))
	}
	return "wsman fault: " + strings.Join(parts, ": ")
}

// IsAccessDenied returns true if the fault indicates access was denied.
func (f *Fault) IsAccessDenied() bool {
	const hresultAccessDenied = 0x80070005
	// WSMan HRESULTs are signed ints in the public API; conversion preserves their wire bits.
	return f.subcodeIs("AccessDenied") || f.WSManCode == 5 || uint32(f.WSManCode) == hresultAccessDenied // #nosec G115 -- intentional HRESULT bit pattern
}

// IsShellNotFound returns true if the fault indicates the shell was not found.
func (f *Fault) IsShellNotFound() bool {
	const shellNotFound = 0x8033805B
	return uint32(f.WSManCode) == shellNotFound || // #nosec G115 -- intentional HRESULT bit pattern
		f.subcodeIs("InvalidSelectors") || f.subcodeIs("InvalidSelectorsInternalError")
}

// IsTimeout returns true if the fault indicates a timeout.
func (f *Fault) IsTimeout() bool {
	const operationTimedOut = 0x80338029               // ERROR_WSMAN_OPERATION_TIMEDOUT
	return uint32(f.WSManCode) == operationTimedOut || // #nosec G115 -- intentional HRESULT bit pattern
		f.subcodeIs("TimedOut") || f.subcodeIs("OperationTimeout")
}

// IsInvalidEnumerationContext reports whether the server rejected the enumeration context.
func (f *Fault) IsInvalidEnumerationContext() bool {
	return f.subcodeIs("InvalidEnumerationContext")
}

func (f *Fault) subcodeIs(name string) bool {
	_, local, found := strings.Cut(strings.TrimSpace(f.Subcode), ":")
	if !found {
		local = strings.TrimSpace(f.Subcode)
	}
	return local == name
}

// IsFault returns true if the error is a WSMan Fault.
func IsFault(err error) bool {
	var f *Fault
	return errors.As(err, &f)
}

// ParseFault parses a SOAP response and returns a Fault if present.
// Returns nil if the response does not contain a fault.
func ParseFault(data []byte) (*Fault, error) {
	return decodeSOAPResponse(data, xml.Name{}, nil)
}

// CheckFault parses a response and returns an error if it contains a fault.
func CheckFault(data []byte) error {
	fault, err := ParseFault(data)
	if err != nil {
		return err
	}
	if fault != nil {
		return fault
	}
	return nil
}

func decodeSOAPResponse(data []byte, expected xml.Name, out any) (*Fault, error) {
	if len(bytes.TrimSpace(data)) == 0 && out == nil {
		return nil, nil
	}
	env := struct {
		XMLName xml.Name      `xml:"http://www.w3.org/2003/05/soap-envelope Envelope"`
		Body    *responseBody `xml:"http://www.w3.org/2003/05/soap-envelope Body"`
	}{Body: &responseBody{expected: expected, out: out}}
	d := xml.NewDecoder(bytes.NewReader(data))
	if err := d.Decode(&env); err != nil {
		return nil, fmt.Errorf("decode SOAP response: %w", err)
	}
	for {
		token, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("decode SOAP response: %w", err)
		}
		switch value := token.(type) {
		case xml.Comment, xml.ProcInst:
			continue
		case xml.CharData:
			if len(bytes.TrimSpace(value)) == 0 {
				continue
			}
		}
		return nil, errors.New("trailing data in SOAP response")
	}
	if !env.Body.decoded {
		return nil, errors.New("missing SOAP response body")
	}
	if out != nil && !env.Body.matched && env.Body.fault == nil {
		return nil, fmt.Errorf("missing SOAP %s response", expected.Local)
	}
	return env.Body.fault, nil
}

type responseBody struct {
	expected xml.Name
	out      any
	fault    *Fault
	decoded  bool
	matched  bool
}

func (b *responseBody) UnmarshalXML(d *xml.Decoder, _ xml.StartElement) error {
	if b.decoded {
		return errors.New("duplicate SOAP response body")
	}
	b.decoded = true
	for {
		token, err := d.Token()
		if err != nil {
			return err
		}
		switch elem := token.(type) {
		case xml.StartElement:
			switch {
			case elem.Name == (xml.Name{Space: NsSoap, Local: "Fault"}):
				if b.fault != nil {
					return errors.New("duplicate SOAP fault")
				}
				b.fault, err = decodeFault(d, &elem)
			case b.out != nil && elem.Name.Local == b.expected.Local &&
				(b.expected.Space == "" || elem.Name.Space == b.expected.Space):
				if b.matched {
					return fmt.Errorf("duplicate SOAP %s response", elem.Name.Local)
				}
				b.matched = true
				err = d.DecodeElement(b.out, &elem)
			default:
				err = d.Skip()
			}
			if err != nil {
				return err
			}
		case xml.EndElement:
			return nil
		}
	}
}

func decodeFault(d *xml.Decoder, start *xml.StartElement) (*Fault, error) {
	var wire struct {
		Code struct {
			Value   string `xml:"Value"`
			Subcode struct {
				Value string `xml:"Value"`
			} `xml:"Subcode"`
		} `xml:"Code"`
		Reason struct {
			Text string `xml:"Text"`
		} `xml:"Reason"`
		Detail struct {
			WSManFault struct {
				Code    int    `xml:"Code,attr"`
				Machine string `xml:"Machine,attr"`
				Message string `xml:"Message"`
			} `xml:"WSManFault"`
		} `xml:"Detail"`
	}
	if err := d.DecodeElement(&wire, start); err != nil {
		return nil, err
	}
	return &Fault{
		Code:      wire.Code.Value,
		Subcode:   wire.Code.Subcode.Value,
		Reason:    wire.Reason.Text,
		WSManCode: wire.Detail.WSManFault.Code,
		Machine:   wire.Detail.WSManFault.Machine,
		Message:   wire.Detail.WSManFault.Message,
	}, nil
}
