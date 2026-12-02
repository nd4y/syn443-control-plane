package contract

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/nd4y/syn443-control-plane/contracts"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

func retainedFixture() (Command, Result, DeviceReceipt) {
	result, p := fixtureRouteDeviceResult()
	c := Command{SchemaVersion: 1, Action: Action, CommandID: p.CommandID, TargetDevice: p.TargetDevice, KeyThumbprint: p.KeyThumbprint,
		AuthorizationBinding: p.AuthorizationBinding, SecurityEpoch: p.SecurityEpoch, RevocationFloor: p.RevocationFloor, RequestedAtMs: p.RequestedAtMs, ExpiresAtMs: p.RequestedAtMs + 60000,
		RouteRef: RouteReference{PolicyRevision: 2, ContentHash: strings.Repeat("a", 64), OutboundTag: "direct", ProfileID: "synthetic-check", ProfileRevision: 1}}
	hash, _ := CommandHash(c)
	result.RequestHash = hash
	raw, _ := json.Marshal(result)
	return c, result, DeviceReceipt{SchemaVersion: 1, Action: Action, CommandID: c.CommandID, RequestHash: hash, ResultHash: identity.Hash(raw), AcceptedAtMs: p.IssuedAtMs}
}
func TestRouteResultReadContractRejectsSelectorsAndPurposeSubstitution(t *testing.T) {
	c, _, _ := retainedFixture()
	v := ResultReadRequest{1, Action, c.TargetDevice, c.CommandID}
	raw, _ := json.Marshal(v)
	if actual, err := DecodeResultReadRequest(raw); err != nil || actual != v {
		t.Fatal("exact closed read")
	}
	for _, bad := range []string{"null", string(raw) + "{}", strings.Replace(string(raw), Action, "runtime.status.v1", 1),
		strings.Replace(string(raw), `"commandId":`, `"url":"https://example.invalid","commandId":`, 1), strings.Replace(string(raw), c.CommandID, "invalid", 1), string(raw) + strings.Repeat(" ", MaxDocumentBytes)} {
		if _, err := DecodeResultReadRequest([]byte(bad)); err == nil {
			t.Fatal("unbounded/foreign read accepted")
		}
	}
}
func TestRouteRetainedResultProjectionPreservesOrdinalsAndExclusiveAcceptance(t *testing.T) {
	c, result, receipt := retainedFixture()
	until := c.ExpiresAtMs + 900000
	v, err := ProjectRetainedResult(c, result, receipt, until)
	if err != nil || v.Observation != "retained" || v.State != "completed" || v.RouteRef != c.RouteRef || v.AcceptedAtMs != receipt.AcceptedAtMs || v.RetainedUntilMs != until {
		t.Fatal("retained semantics", err)
	}
	result.Checks[0].Code = "mutated"
	if v.Checks[0].Code != "ok" {
		t.Fatal("projection borrowed mutable result")
	}
	for _, change := range []func(*Command, *Result, *DeviceReceipt, *int64){
		func(_ *Command, _ *Result, r *DeviceReceipt, _ *int64) { r.AcceptedAtMs = c.ExpiresAtMs },
		func(_ *Command, _ *Result, r *DeviceReceipt, _ *int64) { r.AcceptedAtMs = c.RequestedAtMs - 1 },
		func(_ *Command, _ *Result, r *DeviceReceipt, _ *int64) {
			r.CommandID = identity.Hash([]byte("foreign command"))
		},
		func(_ *Command, _ *Result, _ *DeviceReceipt, u *int64) { *u = c.ExpiresAtMs + 899999 },
		func(_ *Command, _ *Result, _ *DeviceReceipt, u *int64) { *u = c.ExpiresAtMs + 2592000001 },
		func(_ *Command, r *Result, _ *DeviceReceipt, _ *int64) { r.Checks[0].Code = "private_free_text" },
	} {
		c, r, receipt := retainedFixture()
		u := until
		change(&c, &r, &receipt, &u)
		if _, err := ProjectRetainedResult(c, r, receipt, u); err == nil {
			t.Fatal("invalid historical projection")
		}
	}
}
func TestRouteResultReadNormativeSchemaIsClosedAndPurposeBound(t *testing.T) {
	raw, err := contracts.Files.ReadFile("v1/support-route-diagnostic-result.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	var schemaDoc map[string]any
	if json.Unmarshal(raw, &schemaDoc) != nil {
		t.Fatal("schema JSON")
	}
	compiler := jsonschema.NewCompiler()
	id := schemaDoc["$id"].(string)
	if err = compiler.AddResource(id, schemaDoc); err != nil {
		t.Fatal(err)
	}
	schema, err := compiler.Compile(id)
	if err != nil {
		t.Fatal(err)
	}
	c, r, receipt := retainedFixture()
	view, err := ProjectRetainedResult(c, r, receipt, c.ExpiresAtMs+900000)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []any{ResultReadRequest{1, Action, c.TargetDevice, c.CommandID}, view} {
		raw, _ = json.Marshal(value)
		var decoded map[string]any
		json.Unmarshal(raw, &decoded)
		if schema.Validate(decoded) != nil {
			t.Fatal("valid result contract")
		}
		decoded["privateProof"] = "not-allowed"
		if schema.Validate(decoded) == nil {
			t.Fatal("schema accepted extra field")
		}
	}
	raw, _ = json.Marshal(view)
	var decoded map[string]any
	json.Unmarshal(raw, &decoded)
	decoded["observation"] = "live"
	if schema.Validate(decoded) == nil {
		t.Fatal("historical result relabeled live")
	}
	delete(decoded, "observation")
	if schema.Validate(decoded) == nil {
		t.Fatal("historical marker missing")
	}
}
