package contract

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/nd4y/syn443-control-plane/contracts"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

func TestAssignedRouteDeviceOpenAPIMatchesClosedGoWire(t *testing.T) {
	const base = "https://syn443.example.invalid/contracts/v1/"
	const schemaName = "support-assigned-route-diagnostic-device-openapi.json"
	compiler := jsonschema.NewCompiler()
	for _, name := range []string{"support-assigned-route-diagnostic.schema.json", schemaName} {
		raw, err := contracts.Files.ReadFile("v1/" + name)
		var value any
		if err != nil || json.Unmarshal(raw, &value) != nil || compiler.AddResource(base+name, value) != nil {
			t.Fatal("published diagnostic schema could not be loaded")
		}
	}
	result, permit := fixtureRouteDeviceResult()
	resultBytes, err := json.Marshal(result)
	if err != nil {
		t.Fatal("synthetic result could not be marshaled")
	}
	segment := base64.RawURLEncoding.EncodeToString
	offer := DeviceOffer{
		Command: Command{SchemaVersion: 1, Action: Action, CommandID: result.CommandID, TargetDevice: permit.TargetDevice,
			KeyThumbprint: permit.KeyThumbprint, AuthorizationBinding: permit.AuthorizationBinding,
			SecurityEpoch: permit.SecurityEpoch, RevocationFloor: permit.RevocationFloor,
			RequestedAtMs: permit.RequestedAtMs, ExpiresAtMs: permit.RequestedAtMs + 60_000,
			RouteRef: RouteReference{PolicyRevision: 2, ContentHash: strings.Repeat("a", 64), OutboundTag: "static", ProfileID: "home", ProfileRevision: 1}},
		Permit: segment([]byte("{}")) + "." + segment([]byte("{}")) + "." + segment(bytes.Repeat([]byte{1}, 64)),
	}
	if offer.Validate() != nil {
		t.Fatal("synthetic portable shape rejected")
	}
	receipt := DeviceReceipt{SchemaVersion: 1, Action: Action, CommandID: result.CommandID, RequestHash: result.RequestHash,
		ResultHash: identity.Hash(resultBytes), AcceptedAtMs: permit.IssuedAtMs}
	for name, data := range map[string]any{"DeviceOffer": offer, "DeviceResult": result, "DeviceReceipt": receipt} {
		t.Run(name, func(t *testing.T) {
			schema, err := compiler.Compile(base + schemaName + "#/components/schemas/" + name)
			raw, encodeErr := json.Marshal(data)
			var fields map[string]any
			if err != nil || encodeErr != nil || json.Unmarshal(raw, &fields) != nil || schema.Validate(fields) != nil {
				t.Fatal("published schema rejects exact Go device wire")
			}
			for key, value := range fields {
				delete(fields, key)
				if schema.Validate(fields) == nil {
					t.Fatal("published schema accepts a missing field")
				}
				fields[key] = value
			}
			fields["untrusted"] = "synthetic extra"
			if schema.Validate(fields) == nil {
				t.Fatal("published schema accepts an additional field")
			}
		})
	}
	schema, err := compiler.Compile(base + schemaName + "#/components/schemas/CheckOutcome")
	if err != nil || schema.Validate(map[string]any{"outcome": "TRUE", "code": "request_failed"}) == nil {
		t.Fatal("published schema accepts a substituted outcome code")
	}
}
