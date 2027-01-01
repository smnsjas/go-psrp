package wsman

import (
	"encoding/xml"
	"errors"
	"fmt"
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
	// MS-WSMV 3.1.4.14 specifies the numeric fault for an empty Receive.
	// Never swallow another explicit error based on its subcode alone.
	if f.WSManCode != 0 {
		const operationTimedOut = 0x80338029
		return int64(f.WSManCode) == operationTimedOut || int64(f.WSManCode) == operationTimedOut-1<<32
	}
	return f.subcodeIs("TimedOut") || f.subcodeIs("OperationTimeout")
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
	return decodeSOAPResponse(data, nil, xml.Name{}, nil)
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
