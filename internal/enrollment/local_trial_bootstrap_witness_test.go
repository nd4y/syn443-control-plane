package enrollment

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
)

func TestLocalTrialBootstrapWitnessV2SharedCanonicalWire(t *testing.T) {
	raw, err := os.ReadFile("../../contracts/v1/local-trial-bootstrap-witness-v2.json")
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		Request  json.RawMessage       `json:"request"`
		BodyHash string                `json:"bodyHash"`
		Response localTrialWitnessView `json:"response"`
	}
	if identity.DecodeConfiguration(raw, &vector) != nil {
		t.Fatal("invalid shared v2 vector")
	}
	body, err := policy.Canonical(vector.Request)
	if err != nil || identity.Hash(body) != vector.BodyHash {
		t.Fatal("v2 wire changed canonical DPoP body")
	}
	input, err := decodeLocalTrialDeviceWitness(body)
	if err != nil || input.SchemaVersion != 2 || input.InstalledBootstrap == nil || input.InstalledBootstrap.ServiceID != "synthetic-service" ||
		input.InstalledBootstrap.DescriptorRevision != 7 || !input.InstalledBootstrap.valid() || vector.Response.SchemaVersion != 2 ||
		!overlayDigest(vector.Response.WitnessID) || vector.Response.ExpiresAtMs != 1900000090000 {
		t.Fatal("closed v2 vector was not accepted", err)
	}
	for _, invalid := range [][]byte{
		append([]byte(" "), body...),
		bytes.Replace(body, []byte(`"schemaVersion":2`), []byte(`"schemaVersion":1`), 1),
		bytes.Replace(body, []byte(`"schemaVersion":2`), []byte(`"schemaVersion":2,"schemaVersion":2`), 1),
		bytes.Replace(body, []byte(`"descriptorRevision":7`), []byte(`"descriptorRevision":7,"other":1`), 1),
		bytes.Replace(body, []byte(`"descriptorRevision":7`), []byte(`"descriptorRevision":0`), 1),
	} {
		if bytes.Equal(invalid, body) {
			t.Fatal("invalid wire fixture did not change the input")
		}
		if _, err := decodeLocalTrialDeviceWitness(invalid); err == nil {
			t.Fatal("open or noncanonical v2 accepted")
		}
	}
}
