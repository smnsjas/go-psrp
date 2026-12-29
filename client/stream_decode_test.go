package client

import (
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/smnsjas/go-psrpcore/objects"
	"github.com/smnsjas/go-psrpcore/pipeline"
	"github.com/smnsjas/go-psrpcore/serialization"
)

type streamCodecTransport struct {
	pipeline.Transport
	provider serialization.EncryptionProvider
}

func (s *streamCodecTransport) EncryptionProvider() serialization.EncryptionProvider {
	return s.provider
}

type fixtureDecoder struct{}

const syntheticResult = "synthetic stream value"

func (fixtureDecoder) Encrypt([]byte) ([]byte, error) { return nil, errors.ErrUnsupported }
func (fixtureDecoder) Decrypt([]byte) ([]byte, error) { return []byte(syntheticResult), nil }

func TestDecodeUsesCurrentPipelineProvider(t *testing.T) {
	tr := &streamCodecTransport{}
	pl := pipeline.NewWithID(tr, uuid.New(), uuid.New())
	defer pl.Cancel()
	sr := &StreamResult{pipeline: pl}
	data := []byte("<SS>AA==</SS>")
	if _, err := sr.Decode(data); !errors.Is(err, serialization.ErrNoSessionKey) {
		t.Fatalf("missing key: %v", err)
	}
	tr.provider = fixtureDecoder{}
	values, err := sr.Decode(data)
	if err != nil || len(values) != 1 {
		t.Fatalf("decode after exchange: %v", err)
	}
	ss, ok := values[0].(*objects.SecureString)
	if !ok {
		t.Fatalf("decoded type %T", values[0])
	}
	defer ss.Clear()
	plain, err := ss.Decrypt()
	defer clear(plain)
	if err != nil || string(plain) != syntheticResult {
		t.Error("secure stream value changed")
	}
}
