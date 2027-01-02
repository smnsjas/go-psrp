//go:build windows && integration

package auth_test

import (
	"context"
	"encoding/binary"
	"errors"
	"os"
	"regexp"
	"testing"
	"time"

	"github.com/smnsjas/go-psrp/wsman"
	"github.com/smnsjas/go-psrp/wsman/auth"
	"github.com/smnsjas/go-psrp/wsman/transport"
)

// Check the native provider's output before the HTTP transport wraps it in MIME.
// Keep only the count. Tokens and message bodies must stay out of test logs.
type checkedKerberos struct {
	*auth.SSPIProvider
	frames int
}

func (p *checkedKerberos) Wrap(data []byte) ([]byte, error) {
	frame, err := p.SSPIProvider.Wrap(data)
	if err != nil {
		return nil, err
	}
	if len(frame) <= 4+len(data) || int64(binary.LittleEndian.Uint32(frame)) != int64(len(frame)-4-len(data)) {
		return nil, errors.New("unexpected Kerberos token length or extra padding")
	}
	p.frames++
	return frame, nil
}

// TestNativeKerberosFrame requires an authorized domain WinRM endpoint and
// the caller's Windows identity. It only requests the shell inventory.
func TestNativeKerberosFrame(t *testing.T) {
	host := os.Getenv("PSRP_TEST_KERBEROS_HOST")
	if host == "" {
		t.Skip("set PSRP_TEST_KERBEROS_HOST to a domain WinRM hostname")
	}
	if !regexp.MustCompile(`^[a-zA-Z0-9-]+(\.[a-zA-Z0-9-]+)+$`).MatchString(host) {
		t.Fatal("expected a DNS hostname")
	}
	sspi, err := auth.NewSSPIProvider(auth.SSPIConfig{UseDefaultCreds: true}, "WSMAN/"+host)
	if err != nil {
		t.Fatal(err)
	}
	provider := &checkedKerberos{SSPIProvider: sspi}
	a := auth.NewNegotiateAuth(provider)
	if a.Name() != "Kerberos" {
		t.Fatal("expected Kerberos without fallback")
	}
	tr := transport.NewHTTPTransport(transport.WithProxy("direct"))
	tr.Client().Transport = a.Transport(tr.Client().Transport)
	c := wsman.NewClient("http://"+host+":5985/wsman", tr)
	defer func() { _ = c.Close() }()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	if _, err := c.Enumerate(ctx); err != nil {
		t.Fatalf("Kerberos inventory failed: %T", err)
	}
	if provider.frames == 0 {
		t.Fatal("no Kerberos frame observed")
	}
}
