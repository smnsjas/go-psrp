package powershell

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
)

// The guest can omit newlines between consecutive OutOfProc packets. Present
// complete XML packets to the shared transport with one newline after each.
type hvPacketReadWriter struct {
	r          io.Reader
	w          io.Writer
	buf        bytes.Buffer
	carry      []byte
	pendingErr error
	scratch    [32 << 10]byte
}

const maxHvPacketBytes = 1 << 20

var hvTrace = os.Getenv("PSRP_HV_TRACE") != ""

func (n *hvPacketReadWriter) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for n.buf.Len() == 0 {
		if n.pendingErr != nil {
			return 0, n.pendingErr
		}
		readN, err := n.r.Read(n.scratch[:])
		if err != nil {
			n.pendingErr = err
		}
		if readN == 0 && err == nil {
			n.pendingErr = io.ErrNoProgress
		}
		if err := n.frame(n.scratch[:readN]); err != nil {
			n.buf.Reset()
			n.pendingErr = err
			return 0, err
		}
		if n.pendingErr != nil && len(n.carry) > 0 {
			n.pendingErr = fmt.Errorf("incomplete HvSocket packet: %w", errors.Join(io.ErrUnexpectedEOF, n.pendingErr))
		}
	}
	return n.buf.Read(p)
}

func (n *hvPacketReadWriter) Write(p []byte) (int, error) {
	nn, err := n.w.Write(p)
	if nn > 0 && nn < len(p) {
		// A partial frame has no recovery boundary on this stream.
		if socket, ok := n.w.(io.Closer); ok {
			_ = socket.Close()
		}
	}
	if err == nil && nn != len(p) {
		err = io.ErrShortWrite
	}
	return nn, err
}

// frame preserves incomplete XML verbatim across socket reads. Only whitespace
// between packets may be discarded, never a space between attributes.
func (n *hvPacketReadWriter) frame(chunk []byte) error {
	const remoteError = "__HyperVSocketError__"
	// A marker can straddle two reads. Retain enough overlap for the longest
	// marker so a fragmented packet doesn't require rescanning its entire body.
	scan := max(0, len(n.carry)-len(remoteError)+1)
	data := chunk
	if len(n.carry) > 0 {
		data = append(n.carry, chunk...)
		n.carry = data
	}
	if bytes.Contains(data[scan:], []byte(remoteError)) {
		return errors.New("HvSocket remote transport error")
	}
	for len(data) != 0 {
		start := bytes.IndexByte(data, '<')
		if start < 0 {
			break
		}
		data = data[start:]
		scan = max(0, scan-start)
		isData := bytes.HasPrefix(data, []byte("<Data ")) || bytes.HasPrefix(data, []byte("<Data>"))
		endMarker := []byte("/>")
		limit := 256
		if isData {
			endMarker = []byte("</Data>")
			limit = maxHvPacketBytes
		}
		end := bytes.Index(data[scan:min(len(data), limit)], endMarker)
		if end < 0 {
			if len(data) >= limit {
				return fmt.Errorf("HvSocket packet exceeds %d bytes or has no closing element", limit)
			}
			break
		}
		end += scan + len(endMarker)
		if !isData && bytes.IndexByte(data[1:end], '<') >= 0 {
			return errors.New("malformed HvSocket control packet")
		}
		if hvTrace {
			// The packet may contain arbitrary remote script or object data.
			log.Printf("[hvsock-backend] packet data=%t bytes=%d", isData, end)
		}
		n.buf.Grow(end + 1)
		n.buf.Write(data[:end])
		n.buf.WriteByte('\n')
		data = data[end:]
		scan = 0
	}
	data = bytes.TrimLeft(data, " \t\r\n")
	if len(data) >= maxHvPacketBytes {
		return fmt.Errorf("partial HvSocket packet exceeds %d bytes", maxHvPacketBytes)
	}
	n.carry = append(n.carry[:0], data...)
	return nil
}
