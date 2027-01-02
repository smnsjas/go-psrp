//go:build windows

package auth

import (
	"bytes"
	"context"
	"encoding/binary"
	"strings"
	"testing"
)

func TestSSPIMessageFraming(t *testing.T) {
	token := bytes.Repeat([]byte{0x42}, 258)
	for _, padding := range []string{"", "\x02\x02"} {
		got, err := marshalSSPIMessage(token, []byte("sealed"), []byte(padding))
		if err != nil {
			t.Fatal(err)
		}
		// 258 bytes of SSPI token, excluding ciphertext and any padding.
		want := "\x02\x01\x00\x00" + string(token) + "sealed" + padding
		if string(got) != want {
			t.Errorf("unexpected SSPI frame with %d padding bytes", len(padding))
		}
	}
}

func TestWindowsKerberosAndNegotiateUseSeparateSchemes(t *testing.T) {
	for _, test := range []struct {
		name      string
		negotiate bool
	}{
		{name: testKerberosScheme},
		{name: "Negotiate", negotiate: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			p, err := NewKerberosProvider(KerberosProviderConfig{
				TargetSPN: "HTTP/example.test",
				Negotiate: test.negotiate,
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if closeErr := p.Close(); closeErr != nil {
					t.Error(closeErr)
				}
			})
			if name := NewNegotiateAuth(p).Name(); name != test.name {
				t.Fatalf("authentication scheme = %q, want %q", name, test.name)
			}
			if test.negotiate {
				if _, _, err := p.Step(context.Background(), nil); err == nil ||
					!strings.Contains(err.Error(), "verified TLS channel binding") {
					t.Fatalf("Step() without TLS channel binding error = %v", err)
				}
			}
		})
	}
}

func TestWindowsSSPIRejectsUnsupportedCredentialFiles(t *testing.T) {
	for _, cfg := range []KerberosProviderConfig{{CCachePath: "ticket"}, {KeytabPath: "keytab"}} {
		if _, err := NewKerberosProvider(cfg); err == nil {
			t.Fatal("ignored explicit credential file")
		}
	}
}

func TestWindowsSSPIIdentityUsesUTF16CodeUnitLengths(t *testing.T) {
	identity, encodedPassword, err := buildAuthIdentity("", "A😀", "x😀y")
	if err != nil {
		t.Fatal(err)
	}
	defer clear(encodedPassword)
	if identity.DomainLength != 0 || identity.UserLength != 3 || identity.PasswordLength != 4 {
		t.Fatalf("unexpected identity lengths: domain %d, user %d, password %d",
			identity.DomainLength, identity.UserLength, identity.PasswordLength)
	}
	if len(encodedPassword) != 5 || encodedPassword[4] != 0 {
		t.Fatal("temporary UTF-16 buffer lacks the terminating NUL")
	}
}

func TestWindowsSSPIChannelBindingsLayout(t *testing.T) {
	certHash := bytes.Repeat([]byte{0xA5}, 32)
	bindings, err := makeChannelBindings(certHash)
	if err != nil {
		t.Fatal(err)
	}
	appData := bindings[secChannelBindingsHeaderSize:]
	if uint64(binary.LittleEndian.Uint32(bindings[24:28])) != uint64(len(appData)) ||
		binary.LittleEndian.Uint32(bindings[28:32]) != secChannelBindingsHeaderSize {
		t.Fatal("unexpected channel binding length or offset")
	}
	if !bytes.Equal(appData, append([]byte(tlsServerEndPointPrefix), certHash...)) {
		t.Fatal("unexpected channel binding application data")
	}
}
