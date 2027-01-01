package client

import (
	"bytes"
	"encoding/base64"
	"testing"
)

func TestEncodePowerShellScript(t *testing.T) {
	// PowerShell -EncodedCommand expects UTF-16LE, including surrogate pairs.
	encoded := encodePowerShellScript("'$;|`🚀'")
	got, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}
	want := []byte{0x27, 0, '$', 0, ';', 0, '|', 0, '`', 0, 0x3d, 0xd8, 0x80, 0xde, 0x27, 0}
	if !bytes.Equal(got, want) {
		t.Fatalf("decoded script = %x, want %x", got, want)
	}
}
