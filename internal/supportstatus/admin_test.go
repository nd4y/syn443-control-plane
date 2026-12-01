package supportstatus

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"testing"
)

func TestSupportStatusAdminActionsStayClosedAndTargetExactDevice(t *testing.T) {
	fixture := loadFixtures(t)
	command, err := DecodeCommand(fixture.Documents["command"])
	if err != nil {
		t.Fatal(err)
	}
	request, err := DecodeAdminAction(RequestGrant, fixture.Documents["request"])
	if err != nil || request != (AdminAction{Grant: RequestGrant, TargetDevice: command.TargetDevice, TTLSeconds: 300}) {
		t.Fatal("the request lost its exact target or TTL")
	}
	address := adminCommandAddress{SchemaVersion: 1, TargetDevice: command.TargetDevice, CommandID: command.CommandID}
	raw, err := json.Marshal(address)
	if err != nil {
		t.Fatal(err)
	}
	for _, grant := range []string{GetGrant, CancelGrant, ReadResultGrant} {
		action, err := DecodeAdminAction(grant, raw)
		if err != nil || action != (AdminAction{Grant: grant, TargetDevice: command.TargetDevice, CommandID: command.CommandID}) {
			t.Fatal("the selected grant lost its exact scope")
		}
		if fmt.Sprintf("%#v", action) != "SupportStatusAdminAction([redacted])" {
			t.Fatal("action scope is printable")
		}
	}
	for _, grant := range []string{"support.status.*", "support.status.get.other", "configuration.runtime.get", Action} {
		if _, err := DecodeAdminAction(grant, raw); err != ErrInvalid {
			t.Fatal("an unsupported control operation was accepted")
		}
	}
	for _, change := range []patch{
		{Op: "replace", Path: "/schemaVersion", Value: json.RawMessage("2")},
		{Op: "replace", Path: "/targetDevice", Value: json.RawMessage("\"*\"")},
		{Op: "replace", Path: "/commandId", Value: json.RawMessage("\"not-a-digest\"")},
		{Op: "replace", Path: "/commandId", Value: json.RawMessage("null")},
		{Op: "remove", Path: "/targetDevice"},
		{Op: "add", Path: "/targetKind", Value: json.RawMessage("\"group\"")},
		{Op: "add", Path: "/ttlSeconds", Value: json.RawMessage("60")},
	} {
		if _, err := DecodeAdminAction(GetGrant, patched(t, raw, []patch{change})); err != ErrInvalid {
			t.Fatal("an invalid address was accepted", change.Path)
		}
	}
	if _, err := DecodeAdminAction(RequestGrant, raw); err != ErrInvalid {
		t.Fatal("an address was accepted as a new request")
	}
	if _, err := DecodeAdminAction(ReadResultGrant, fixture.Documents["request"]); err != ErrInvalid {
		t.Fatal("a request was accepted as a result read")
	}
}

func assertStatusProjectionKeys(t *testing.T, value any, names ...string) {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	object, ok := document(t, raw).(map[string]any)
	slices.Sort(names)
	if !ok || !slices.Equal(slices.Sorted(maps.Keys(object)), names) {
		t.Fatal("the projection has unexpected fields")
	}
}

func TestSupportStatusAdminMetadataExposesOnlyScopedCommandState(t *testing.T) {
	fixture := loadFixtures(t)
	command, cErr := DecodeCommand(fixture.Documents["command"])
	requested, rErr := DecodeReceipt(fixture.Documents["receipt"])
	if cErr != nil || rErr != nil {
		t.Fatal("invalid metadata fixture")
	}
	completed, err := Transition(command, requested, "complete", fixture.NowMs, fixture.Hashes["result"])
	if err != nil {
		t.Fatal(err)
	}
	for _, receipt := range []Receipt{requested, completed} {
		value, err := ProjectMetadata(command, receipt)
		if err != nil || value.State != receipt.State || value.TargetDevice != command.TargetDevice ||
			value.CommandID != command.CommandID || value.RequestedAtMs != command.RequestedAtMs || value.ExpiresAtMs != command.ExpiresAtMs {
			t.Fatal("the metadata lost the scoped state")
		}
		assertStatusProjectionKeys(t, value, "schemaVersion", "targetDevice", "commandId", "state", "requestedAtMs", "expiresAtMs")
		if fmt.Sprintf("%#v", value) != "SupportStatusMetadata([redacted])" {
			t.Fatal("metadata is printable")
		}
	}
	for _, change := range []func(*Receipt){
		func(r *Receipt) { r.CommandID = fixture.Hashes["result"] },
		func(r *Receipt) { r.RequestHash = fixture.Hashes["result"] },
		func(r *Receipt) { r.AcceptedAtMs = command.ExpiresAtMs },
	} {
		receipt := completed
		change(&receipt)
		if _, err := ProjectMetadata(command, receipt); err != ErrInvalid {
			t.Fatal("unbound metadata was accepted")
		}
	}
}

func TestSupportStatusAdminResultRequiresExactCompletedReceipt(t *testing.T) {
	fixture := loadFixtures(t)
	command, cErr := DecodeCommand(fixture.Documents["command"])
	requested, qErr := DecodeReceipt(fixture.Documents["receipt"])
	result, rErr := DecodeResult(fixture.Documents["result"])
	if cErr != nil || qErr != nil || rErr != nil {
		t.Fatal("invalid result fixture")
	}
	completed, err := Transition(command, requested, "complete", fixture.NowMs, fixture.Hashes["result"])
	if err != nil {
		t.Fatal(err)
	}
	projection, err := ProjectAdminResult(command, completed, result)
	if err != nil || projection.TargetDevice != command.TargetDevice || projection.CommandID != command.CommandID ||
		projection.Snapshot != result.Snapshot || projection.AcceptedAtMs != fixture.NowMs ||
		projection.CapturedAfterMs != result.CapturedAfterMs || projection.CapturedBeforeMs != result.CapturedBeforeMs {
		t.Fatal("the frozen status or acceptance time changed")
	}
	assertStatusProjectionKeys(t, projection, "schemaVersion", "targetDevice", "commandId",
		"capturedAfterMs", "capturedBeforeMs", "acceptedAtMs", "snapshot")
	assertStatusProjectionKeys(t, projection.Snapshot, "build", "phase", "policyRevision", "engineKnown", "engineActive", "network")
	if fmt.Sprintf("%v", projection) != "SupportStatusAdminResult([redacted])" {
		t.Fatal("result is printable")
	}
	if _, err := ProjectAdminResult(command, requested, result); err != ErrInvalid {
		t.Fatal("a result with a pending receipt was accepted")
	}
	changed := result
	changed.Snapshot.Network = "wifi"
	if _, err := ProjectAdminResult(command, completed, changed); err != ErrInvalid {
		t.Fatal("a changed result digest was accepted")
	}
	for _, change := range []func(*Result){
		func(r *Result) { r.CommandID = fixture.Hashes["result"] },
		func(r *Result) { r.RequestHash = fixture.Hashes["result"] },
		func(r *Result) { r.CapturedAfterMs, r.CapturedBeforeMs = fixture.NowMs+1, fixture.NowMs+1 },
		func(r *Result) {
			r.CapturedAfterMs, r.CapturedBeforeMs = command.RequestedAtMs-1, command.RequestedAtMs
		},
		func(r *Result) { r.CapturedAfterMs, r.CapturedBeforeMs = fixture.NowMs, fixture.NowMs+30_001 },
	} {
		changed = result
		change(&changed)
		matchingDigest, hashErr := ResultHash(changed)
		if hashErr != nil {
			t.Fatal("invalid negative fixture")
		}
		receipt := completed
		receipt.ResultHash = matchingDigest
		if _, err := ProjectAdminResult(command, receipt, changed); err != ErrInvalid {
			t.Fatal("a valid digest over unbound capture data was accepted")
		}
	}
}
