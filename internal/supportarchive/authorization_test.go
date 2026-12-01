package supportarchive

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/nd4y/syn443-control-plane/contracts"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

type archiveAuthorizationVectors struct {
	SchemaVersion int                        `json:"schemaVersion"`
	Documents     map[string]json.RawMessage `json:"documents"`
	Hashes        map[string]string          `json:"hashes"`
	Checks        []struct {
		Name  string `json:"name"`
		Kind  string `json:"kind"`
		Wire  string `json:"wire"`
		NowMs int64  `json:"nowMs"`
		Valid bool   `json:"valid"`
	} `json:"checks"`
}
type archiveAuthorizationFixture struct {
	request      Request
	command      Command
	approval     ApprovalClaims
	permit       PermitClaims
	confirmation DeviceConfirmation
	live         LiveBinding
	operator     OperatorBinding
}

func archiveAuthorizationFixtureForTest(t *testing.T) (archiveAuthorizationFixture, archiveAuthorizationVectors) {
	t.Helper()
	raw, err := contracts.Files.ReadFile("v1/support-archive-authorization-vectors.json")
	var vectors archiveAuthorizationVectors
	if err != nil || json.Unmarshal(raw, &vectors) != nil || vectors.SchemaVersion != 1 ||
		len(vectors.Documents) != 5 || len(vectors.Hashes) != 2 || len(vectors.Checks) != 38 {
		t.Fatal("invalid archive authorization vector inventory", err)
	}
	var f archiveAuthorizationFixture
	for name, value := range map[string]interface{ Validate() error }{
		"request": &f.request, "command": &f.command, "approval": &f.approval,
		"permit": &f.permit, "confirmation": &f.confirmation,
	} {
		if decodeAuthorization(vectors.Documents[name], value) != nil {
			t.Fatal("invalid archive authorization fixture", name)
		}
	}
	f.live = LiveBinding{TargetDevice: f.command.TargetDevice, KeyThumbprint: f.command.KeyThumbprint,
		AuthorizationBinding: f.command.AuthorizationBinding, SecurityEpoch: f.command.SecurityEpoch,
		RevocationFloor: f.command.RevocationFloor, UntilMs: f.command.ExpiresAtMs}
	f.operator = OperatorBinding{RequesterHash: f.approval.RequestedBy, GrantIncarnation: f.approval.RequestGrantIncarnation,
		UntilMs: f.command.ExpiresAtMs}
	return f, vectors
}
func archiveAuthorizationDocument(t *testing.T, raw []byte) any {
	t.Helper()
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		t.Fatal(err)
	}
	return value
}
func (f archiveAuthorizationFixture) checkWire(kind string, raw []byte, nowMs int64) error {
	switch kind {
	case "request":
		_, err := DecodeRequest(raw)
		return err
	case "command":
		value, err := DecodeCommand(raw)
		if err == nil {
			err = ValidateCommandForRequest(value, f.request)
		}
		return err
	case "approval":
		value, err := DecodeApprovalClaims(raw)
		if err == nil {
			err = ValidateApprovalForCommand(value, f.command, f.operator, nowMs)
		}
		return err
	case "permit":
		value, err := DecodePermitClaims(raw)
		if err == nil {
			err = ValidateIssuance(value, f.approval, f.command, f.live, f.operator, nowMs)
		}
		return err
	case "confirmation":
		value, err := DecodeDeviceConfirmation(raw)
		if err == nil {
			err = ValidateConfirmationForCommand(value, f.permit, f.approval, f.command, f.live, f.operator, f.confirmation.PermitHash, nowMs)
		}
		return err
	default:
		return ErrInvalid
	}
}

func TestArchiveAuthorizationClosedSchemaAndCanonicalVectors(t *testing.T) {
	f, vectors := archiveAuthorizationFixtureForTest(t)
	raw, err := contracts.Files.ReadFile("v1/support-archive-authorization.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	compiler := jsonschema.NewCompiler()
	const resource = "https://syn443.example.invalid/contracts/v1/support-archive-authorization.schema.json"
	if err := compiler.AddResource(resource, archiveAuthorizationDocument(t, raw)); err != nil {
		t.Fatal(err)
	}
	schema, err := compiler.Compile(resource)
	if err != nil {
		t.Fatal(err)
	}
	for name, document := range vectors.Documents {
		if schema.Validate(archiveAuthorizationDocument(t, document)) != nil || f.checkWire(name, document, f.permit.IssuedAtMs) != nil {
			t.Fatal("closed schema or model rejected its normative document", name)
		}
	}
	commandHash, commandErr := CommandHash(f.command)
	confirmationHash, confirmationErr := ConfirmationHash(f.confirmation)
	if commandErr != nil || confirmationErr != nil || commandHash != vectors.Hashes["command"] || confirmationHash != vectors.Hashes["confirmation"] ||
		commandHash != f.confirmation.RequestHash {
		t.Fatal("canonical model hashes differ from public vectors")
	}
	seen := make(map[string]bool)
	for _, check := range vectors.Checks {
		if seen[check.Name] {
			t.Fatal("duplicate conformance case")
		}
		seen[check.Name] = true
		t.Run(check.Name, func(t *testing.T) {
			if valid := f.checkWire(check.Kind, []byte(check.Wire), check.NowMs) == nil; valid != check.Valid {
				t.Fatal("canonical archive conformance outcome differs", valid)
			}
		})
	}
}

func TestArchiveAuthorizationRejectsOpenMissingNullAndOversizedWire(t *testing.T) {
	f, vectors := archiveAuthorizationFixtureForTest(t)
	for name, document := range vectors.Documents {
		var original map[string]json.RawMessage
		if json.Unmarshal(document, &original) != nil {
			t.Fatal("invalid fixture")
		}
		for field := range original {
			for _, missing := range []bool{false, true} {
				changed := make(map[string]json.RawMessage)
				for key, value := range original {
					changed[key] = value
				}
				if missing {
					delete(changed, field)
				} else {
					changed[field] = json.RawMessage("null")
				}
				raw, _ := json.Marshal(changed)
				if f.checkWire(name, raw, f.permit.IssuedAtMs) == nil {
					t.Fatal("omitted or null required member accepted", name, field)
				}
			}
		}
		for _, raw := range [][]byte{
			bytes.Replace(document, []byte(`"schemaVersion"`), []byte(`"SchemaVersion"`), 1),
			append(append([]byte(nil), document...), []byte(` {}`)...),
			append(bytes.Repeat([]byte(" "), MaxDocumentBytes), document...), []byte("null"),
		} {
			if f.checkWire(name, raw, f.permit.IssuedAtMs) == nil {
				t.Fatal("open, ambiguous or unbounded wire accepted", name)
			}
		}
	}
}

func TestArchiveAuthorizationRequiresOriginalOperatorAndCurrentDevice(t *testing.T) {
	f, _ := archiveAuthorizationFixtureForTest(t)
	check := func(live LiveBinding, operator OperatorBinding) error {
		return ValidateConfirmationForCommand(f.confirmation, f.permit, f.approval, f.command, live, operator,
			f.confirmation.PermitHash, f.permit.IssuedAtMs+1)
	}
	if check(f.live, f.operator) != nil {
		t.Fatal("original authority rejected")
	}
	for name, change := range map[string]func(*LiveBinding){
		"device": func(v *LiveBinding) { v.TargetDevice = "syntheticOther01" },
		"key":    func(v *LiveBinding) { v.KeyThumbprint = identity.Hash([]byte("synthetic other current key")) },
		"binding": func(v *LiveBinding) {
			v.AuthorizationBinding = identity.Hash([]byte("synthetic other current account"))
		},
		"epoch": func(v *LiveBinding) { v.SecurityEpoch++ }, "floor": func(v *LiveBinding) { v.RevocationFloor++ },
		"missing epoch": func(v *LiveBinding) { v.SecurityEpoch = 0 }, "deadline": func(v *LiveBinding) { v.UntilMs = f.permit.IssuedAtMs + 1 },
	} {
		live := f.live
		change(&live)
		if check(live, f.operator) == nil {
			t.Fatal("confirmation adopted changed device authority", name)
		}
	}
	for name, change := range map[string]func(*OperatorBinding){
		"requester": func(v *OperatorBinding) { v.RequesterHash = identity.Hash([]byte("synthetic other operator")) },
		"regrant":   func(v *OperatorBinding) { v.GrantIncarnation++ },
		"missing":   func(v *OperatorBinding) { v.GrantIncarnation = 0 },
		"deadline":  func(v *OperatorBinding) { v.UntilMs = f.permit.IssuedAtMs + 1 },
	} {
		operator := f.operator
		change(&operator)
		if check(f.live, operator) == nil {
			t.Fatal("confirmation adopted changed original operator authority", name)
		}
	}
}

func TestArchiveAuthorizationPreservesOriginalWindowAndStrictExpiry(t *testing.T) {
	f, _ := archiveAuthorizationFixtureForTest(t)
	for _, now := range []int64{f.permit.IssuedAtMs, f.permit.IssuedAtMs + 1, f.permit.ExpiresAtMs - 1} {
		if ValidateConfirmationForCommand(f.confirmation, f.permit, f.approval, f.command, f.live, f.operator, f.confirmation.PermitHash, now) != nil {
			t.Fatal("live first confirmation or exact model retry rejected")
		}
	}
	for _, now := range []int64{0, f.permit.IssuedAtMs - 1, f.permit.ExpiresAtMs, f.permit.ExpiresAtMs + 1, maxWireInt + 1} {
		if ValidateConfirmationForCommand(f.confirmation, f.permit, f.approval, f.command, f.live, f.operator, f.confirmation.PermitHash, now) == nil {
			t.Fatal("client confirmation extended or backdated the original window")
		}
	}
	for _, ttl := range []int{MinTTLSeconds, MaxTTLSeconds} {
		request, command := f.request, f.command
		request.TTLSeconds = ttl
		command.ExpiresAtMs = command.RequestedAtMs + int64(ttl)*1000
		if ValidateCommandForRequest(command, request) != nil {
			t.Fatal("existing LOG-07 lifetime boundary changed")
		}
		command.ExpiresAtMs++
		if ValidateCommandForRequest(command, request) == nil {
			t.Fatal("command silently gained another millisecond")
		}
	}
	for _, now := range []int64{f.permit.IssuedAtMs - 1, f.permit.IssuedAtMs + 1} {
		if ValidateIssuance(f.permit, f.approval, f.command, f.live, f.operator, now) == nil {
			t.Fatal("issuance accepted a non-original signing time")
		}
	}
	command := f.command
	command.ExpiresAtMs = command.RequestedAtMs + MaxTTLSeconds*1000
	hash, _ := CommandHash(command)
	approval, permit := f.approval, f.permit
	approval.RequestHash, permit.RequestHash = hash, hash
	approval.ExpiresAtMs, permit.ExpiresAtMs = command.ExpiresAtMs, command.ExpiresAtMs
	live, operator := f.live, f.operator
	live.UntilMs, operator.UntilMs = command.ExpiresAtMs, command.ExpiresAtMs
	for _, age := range []int64{180_000, 180_001} {
		permit.IssuedAtMs = approval.ApprovedAtMs + age
		if valid := ValidateIssuance(permit, approval, command, live, operator, permit.IssuedAtMs) == nil; valid != (age == 180_000) {
			t.Fatal("original approval freshness boundary changed")
		}
	}
}

func TestArchiveConfirmationRequiresExactPreviewBytesAndRemoteAllowlist(t *testing.T) {
	f, _ := archiveAuthorizationFixtureForTest(t)
	_, _, raw, manifest, _, _ := ciphertextFixture(t)
	confirmation := f.confirmation
	confirmation.ZIPSHA256, confirmation.ManifestSHA256, confirmation.ArchiveBytes = hash(raw), hash(manifest), len(raw)
	check := func(zip, preview []byte, declaration DeviceConfirmation) error {
		_, err := ValidateConfirmedArchive(zip, preview, declaration, f.permit, f.approval, f.command,
			f.live, f.operator, f.confirmation.PermitHash, f.permit.IssuedAtMs+1)
		return err
	}
	frame, err := ValidateConfirmedArchive(raw, manifest, confirmation, f.permit, f.approval, f.command,
		f.live, f.operator, f.confirmation.PermitHash, f.permit.IssuedAtMs+1)
	if err != nil || frame.Bytes != len(raw) || frame.PresentComponents != 1 {
		t.Fatal("exact approved remote frame rejected", err)
	}
	changedZIP := bytes.Clone(raw)
	changedZIP[0] ^= 1
	if check(changedZIP, manifest, confirmation) == nil {
		t.Fatal("changed ZIP inherited preview approval")
	}
	changedManifest := append(bytes.Clone(manifest), '\n')
	if check(raw, changedManifest, confirmation) == nil {
		t.Fatal("equivalent JSON with different manifest bytes inherited preview approval")
	}
	rebound := confirmation
	rebound.ManifestSHA256 = hash(changedManifest)
	if check(raw, changedManifest, rebound) == nil {
		t.Fatal("confirmed manifest did not match the actual embedded bytes")
	}
	rebound = confirmation
	rebound.ArchiveBytes++
	if check(raw, manifest, rebound) == nil {
		t.Fatal("wrong approved byte count accepted")
	}
	content := map[string][]byte{"health.json": []byte(`{"schemaVersion":1,"phase":"Off","reason":"user_stop","raw":"synthetic prohibited field"}`)}
	unsafeManifest := remoteManifestFixture(t, content)
	unsafeZIP := remoteArchiveFixture(t, content, unsafeManifest)
	rebound = confirmation
	rebound.ZIPSHA256, rebound.ManifestSHA256, rebound.ArchiveBytes = hash(unsafeZIP), hash(unsafeManifest), len(unsafeZIP)
	if check(unsafeZIP, unsafeManifest, rebound) == nil {
		t.Fatal("confirmation bypassed the remote content allowlist")
	}
	if _, err := ValidateConfirmedArchive(raw, manifest, confirmation, f.permit, f.approval, f.command,
		f.live, f.operator, f.confirmation.PermitHash, f.permit.ExpiresAtMs); err == nil {
		t.Fatal("valid bytes bypassed exact upload expiry")
	}
}

func TestArchiveAuthorizationPurposesAndLogValuesRemainSeparate(t *testing.T) {
	f, _ := archiveAuthorizationFixtureForTest(t)
	if ApprovalType == PermitType || ApprovalType == supportstatus.ApprovalType || PermitType == supportstatus.PermitType ||
		ApprovalType == supportstatus.ReconnectApprovalType || PermitType == supportstatus.ReconnectPermitType || RequestGrant == supportstatus.RequestGrant {
		t.Fatal("archive signing or request purpose aliases another support command")
	}
	for _, value := range []any{f.request, f.command, f.approval, f.permit, f.confirmation, f.live, f.operator} {
		for _, output := range []string{fmt.Sprint(value), fmt.Sprintf("%#v", value)} {
			if !strings.Contains(output, "[redacted]") && !strings.Contains(output, "[unverified,redacted]") ||
				strings.Contains(output, f.command.TargetDevice) || strings.Contains(output, f.command.CommandID) ||
				strings.Contains(output, f.confirmation.ZIPSHA256) || strings.Contains(output, f.approval.RequestedBy) {
				t.Fatal("authorization metadata escaped its closed log representation")
			}
		}
	}
}
