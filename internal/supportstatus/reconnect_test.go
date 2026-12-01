package supportstatus

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/nd4y/syn443-control-plane/contracts"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

type reconnectVectors struct {
	SchemaVersion int                        `json:"schemaVersion"`
	Documents     map[string]json.RawMessage `json:"documents"`
	Hashes        map[string]string          `json:"hashes"`
}

func readReconnectVectors(t *testing.T) reconnectVectors {
	t.Helper()
	raw, err := contracts.Files.ReadFile("v1/support-reconnect-vectors.json")
	var vectors reconnectVectors
	if err != nil || json.Unmarshal(raw, &vectors) != nil || vectors.SchemaVersion != 1 ||
		len(vectors.Documents) != 6 || len(vectors.Hashes) != 2 {
		t.Fatal("invalid reconnect vector inventory")
	}
	return vectors
}

func readReconnectTestValue[T any](t *testing.T, raw []byte, decoder func([]byte) (T, error)) T {
	t.Helper()
	value, err := decoder(raw)
	if err != nil {
		t.Fatal("invalid canonical fixture")
	}
	return value
}

func reconnectTestBinding(c ReconnectCommand) ReconnectBinding {
	return ReconnectBinding{
		TargetDevice: c.TargetDevice, KeyThumbprint: c.KeyThumbprint, AuthorizationBinding: c.AuthorizationBinding,
		SecurityEpoch: c.SecurityEpoch, RevocationFloor: c.RevocationFloor, UntilMs: c.ExpiresAtMs,
	}
}

func reconnectTestOperator(a ReconnectApprovalClaims, c ReconnectCommand) ReconnectOperatorBinding {
	return ReconnectOperatorBinding{RequesterHash: a.RequestedBy, GrantIncarnation: a.RequestGrantIncarnation, UntilMs: c.ExpiresAtMs}
}

func validateReconnectTestDocument(name string, raw []byte) error {
	switch name {
	case "request":
		_, err := DecodeReconnectRequest(raw)
		return err
	case "command":
		_, err := DecodeReconnectCommand(raw)
		return err
	case "approval":
		_, err := DecodeReconnectApprovalClaims(raw)
		return err
	case "permit":
		_, err := DecodeReconnectPermitClaims(raw)
		return err
	case "result":
		_, err := DecodeReconnectResult(raw)
		return err
	case "receipt":
		_, err := DecodeReconnectReceipt(raw)
		return err
	default:
		return ErrInvalid
	}
}

func TestReconnectContractSchemaAndCanonicalVectors(t *testing.T) {
	vectors := readReconnectVectors(t)
	raw, err := contracts.Files.ReadFile("v1/support-reconnect.schema.json")
	if err != nil {
		t.Fatal("missing schema")
	}
	compiler := jsonschema.NewCompiler()
	const id = "https://syn443.example.invalid/contracts/v1/support-reconnect.schema.json"
	if compiler.AddResource(id, document(t, raw)) != nil {
		t.Fatal("invalid schema resource")
	}
	schema, err := compiler.Compile(id)
	if err != nil {
		t.Fatal("invalid schema")
	}
	for name, raw := range vectors.Documents {
		t.Run(name, func(t *testing.T) {
			if schema.Validate(document(t, raw)) != nil || validateReconnectTestDocument(name, raw) != nil {
				t.Fatal("reconnect shape rejected")
			}
		})
	}
	for _, test := range []struct{ name, field, value string }{
		{"request", "ttlSeconds", "59"},
		{"request", "ttlSeconds", "901"},
		{"request", "action", `"runtime.status.v1"`},
		{"request", "endpoint", `"https://synthetic.example.invalid"`},
		{"command", "securityEpoch", "0"},
		{"command", "revocationFloor", "9007199254740992"},
		{"approval", "requestGrantIncarnation", "null"},
		{"approval", "audience", `"syn443-support-status-publisher"`},
		{"permit", "scope", `"runtime.status.v1"`},
		{"permit", "audience", `"syn443-support-status"`},
		{"result", "disposition", `"reconnected"`},
		{"result", "desiredOn", "true"},
		{"result", "text", `"synthetic text"`},
		{"receipt", "state", `"online"`},
		{"receipt", "acceptedAtMs", "0"},
	} {
		t.Run(test.name+"/"+test.field+"/"+test.value, func(t *testing.T) {
			changed := patched(t, vectors.Documents[test.name], []patch{{Op: "add", Path: "/" + test.field, Value: json.RawMessage(test.value)}})
			if schema.Validate(document(t, changed)) == nil || validateReconnectTestDocument(test.name, changed) == nil {
				t.Fatal("invalid reconnect shape accepted")
			}
		})
	}

	command := readReconnectTestValue(t, vectors.Documents["command"], DecodeReconnectCommand)
	if hash, err := ReconnectRequestHash(command); err != nil || hash != vectors.Hashes["command"] {
		t.Fatal("unexpected canonical command hash")
	}
	result := readReconnectTestValue(t, vectors.Documents["result"], DecodeReconnectResult)
	if hash, err := ReconnectResultHash(result); err != nil || hash != vectors.Hashes["result"] {
		t.Fatal("unexpected canonical result hash")
	}
}

func TestReconnectContractPreservesClosedPurposeDecoders(t *testing.T) {
	vectors := readReconnectVectors(t)
	status := loadFixtures(t)
	for name, legacyDecoder := range map[string]func([]byte) error{
		"request":  func(raw []byte) error { _, err := DecodeRequest(raw); return err },
		"command":  func(raw []byte) error { _, err := DecodeCommand(raw); return err },
		"approval": func(raw []byte) error { _, err := DecodeApprovalClaims(raw); return err },
		"permit":   func(raw []byte) error { _, err := DecodePermitClaims(raw); return err },
		"result":   func(raw []byte) error { _, err := DecodeResult(raw); return err },
		"receipt":  func(raw []byte) error { _, err := DecodeReceipt(raw); return err },
	} {
		if legacyDecoder(vectors.Documents[name]) == nil ||
			validateReconnectTestDocument(name, status.Documents[name]) == nil {
			t.Fatal("cross-purpose document accepted")
		}
	}
	result := vectors.Documents["result"]
	for name, raw := range map[string][]byte{
		"duplicate":   bytes.Replace(result, []byte(`"schemaVersion": 1`), []byte(`"schemaVersion": 1, "schemaVersion": 1`), 1),
		"case-folded": bytes.Replace(result, []byte(`"commandId"`), []byte(`"CommandId"`), 1),
		"missing":     patched(t, result, []patch{{Op: "remove", Path: "/disposition"}}),
		"null":        patched(t, result, []patch{{Op: "replace", Path: "/disposition", Value: json.RawMessage("null")}}),
		"oversized":   []byte(strings.Repeat(" ", MaxDocumentBytes) + string(result)),
		"trailing":    append(bytes.Clone(result), []byte("{}")...),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := DecodeReconnectResult(raw); err == nil {
				t.Fatal("malformed reconnect result accepted")
			}
		})
	}
}

func TestReconnectContractBindsOriginalTTLAndLiveAuthority(t *testing.T) {
	vectors := readReconnectVectors(t)
	request := readReconnectTestValue(t, vectors.Documents["request"], DecodeReconnectRequest)
	command := readReconnectTestValue(t, vectors.Documents["command"], DecodeReconnectCommand)
	approval := readReconnectTestValue(t, vectors.Documents["approval"], DecodeReconnectApprovalClaims)
	permit := readReconnectTestValue(t, vectors.Documents["permit"], DecodeReconnectPermitClaims)
	live := reconnectTestBinding(command)
	operator := reconnectTestOperator(approval, command)
	if ValidateReconnectCommandForRequest(command, request) != nil ||
		ValidateReconnectIssuance(permit, approval, command, live, operator, permit.IssuedAtMs) != nil {
		t.Fatal("expected original scope to pass")
	}
	extendedCommand := command
	extendedCommand.ExpiresAtMs += 1000
	if ValidateReconnectCommandForRequest(extendedCommand, request) == nil ||
		ValidateReconnectPermitForCommand(permit, extendedCommand, live, permit.IssuedAtMs) == nil {
		t.Fatal("original request lifetime was not immutable")
	}

	for name, mutate := range map[string]func(*ReconnectBinding){
		"device":           func(value *ReconnectBinding) { value.TargetDevice = "different-device" },
		"key":              func(value *ReconnectBinding) { value.KeyThumbprint = command.AuthorizationBinding },
		"device-grant":     func(value *ReconnectBinding) { value.AuthorizationBinding = command.KeyThumbprint },
		"epoch":            func(value *ReconnectBinding) { value.SecurityEpoch++ },
		"floor":            func(value *ReconnectBinding) { value.RevocationFloor++ },
		"authority-cutoff": func(value *ReconnectBinding) { value.UntilMs = permit.ExpiresAtMs - 1 },
	} {
		t.Run(name, func(t *testing.T) {
			changed := live
			mutate(&changed)
			if ValidateReconnectPermitForCommand(permit, command, changed, permit.IssuedAtMs) == nil {
				t.Fatal("changed current binding accepted")
			}
		})
	}
	for name, mutate := range map[string]func(*ReconnectOperatorBinding){
		"actor":     func(value *ReconnectOperatorBinding) { value.RequesterHash = command.KeyThumbprint },
		"regrant":   func(value *ReconnectOperatorBinding) { value.GrantIncarnation++ },
		"shortened": func(value *ReconnectOperatorBinding) { value.UntilMs = approval.ExpiresAtMs - 1 },
	} {
		t.Run(name, func(t *testing.T) {
			changed := operator
			mutate(&changed)
			if ValidateReconnectIssuance(permit, approval, command, live, changed, permit.IssuedAtMs) == nil {
				t.Fatal("changed original requester binding accepted")
			}
		})
	}
	for name, mutate := range map[string]func(*ReconnectPermitClaims){
		"command-id":      func(value *ReconnectPermitClaims) { value.CommandID = command.KeyThumbprint },
		"request-hash":    func(value *ReconnectPermitClaims) { value.RequestHash = command.KeyThumbprint },
		"requested-at":    func(value *ReconnectPermitClaims) { value.RequestedAtMs++ },
		"purpose":         func(value *ReconnectPermitClaims) { value.Scope = Action },
		"audience":        func(value *ReconnectPermitClaims) { value.Audience = PermitAudience },
		"approval-expiry": func(value *ReconnectPermitClaims) { value.ExpiresAtMs = approval.ExpiresAtMs + 1 },
	} {
		t.Run(name, func(t *testing.T) {
			changed := permit
			mutate(&changed)
			if ValidateReconnectIssuance(changed, approval, command, live, operator, permit.IssuedAtMs) == nil {
				t.Fatal("substituted permit accepted")
			}
		})
	}
	if ValidateReconnectPermitForCommand(permit, command, live, permit.IssuedAtMs-1) == nil ||
		ValidateReconnectPermitForCommand(permit, command, live, permit.ExpiresAtMs) == nil ||
		ValidateReconnectPermitForCommand(permit, command, live, permit.ExpiresAtMs-1) != nil {
		t.Fatal("unexpected permit time boundary")
	}
	if ValidateReconnectOriginalOperator(approval, command, operator, approval.ExpiresAtMs) != nil ||
		ValidateReconnectApprovalForCommand(approval, command, operator, approval.ExpiresAtMs) == nil ||
		ValidateReconnectOriginalOperator(approval, command, operator, operator.UntilMs) == nil {
		t.Fatal("historical authorization and new issuance have different time bounds")
	}
}

func TestReconnectContractSettlesOneClosedResponseWithinOriginalWindow(t *testing.T) {
	vectors := readReconnectVectors(t)
	command := readReconnectTestValue(t, vectors.Documents["command"], DecodeReconnectCommand)
	permit := readReconnectTestValue(t, vectors.Documents["permit"], DecodeReconnectPermitClaims)
	fixtureResult := readReconnectTestValue(t, vectors.Documents["result"], DecodeReconnectResult)
	fixtureReceipt := readReconnectTestValue(t, vectors.Documents["receipt"], DecodeReconnectReceipt)
	live := reconnectTestBinding(command)
	requested, err := NewReconnectReceipt(command)
	if err != nil || requested.State != "requested" || requested.AcceptedAtMs != 0 || requested.ResultHash != "" {
		t.Fatal("invalid pending receipt")
	}
	for _, disposition := range []ReconnectDisposition{ReconnectAcknowledged, ReconnectDismissed} {
		t.Run(string(disposition), func(t *testing.T) {
			result := fixtureResult
			result.Disposition = disposition
			at := fixtureReceipt.AcceptedAtMs
			accepted, err := TransitionReconnect(command, permit, live, result.PermitHash, requested, result, at)
			if err != nil || accepted.State != string(disposition) || accepted.AcceptedAtMs != at {
				t.Fatal("closed response was not accepted")
			}
			if disposition == ReconnectAcknowledged && accepted != fixtureReceipt {
				t.Fatal("receipt differs from conformance vector")
			}
			retry, err := TransitionReconnect(command, permit, live, result.PermitHash, accepted, result, at+1)
			if err != nil || retry != accepted {
				t.Fatal("repeat changed the original receipt")
			}
			conflicting := result
			conflicting.Disposition = ReconnectAcknowledged
			if disposition == ReconnectAcknowledged {
				conflicting.Disposition = ReconnectDismissed
			}
			if _, err := TransitionReconnect(command, permit, live, result.PermitHash, accepted, conflicting, at+1); !errors.Is(err, ErrConflict) {
				t.Fatal("conflicting response was not rejected")
			}
			if _, err := TransitionReconnect(command, permit, live, command.KeyThumbprint, requested, result, at); err == nil {
				t.Fatal("different signed permit digest accepted")
			}
			for _, prior := range []ReconnectReceipt{requested, accepted} {
				if _, err := TransitionReconnect(command, permit, live, result.PermitHash, prior, result, permit.ExpiresAtMs); err == nil {
					t.Fatal("settlement or retry accepted at expiry")
				}
			}
		})
	}
}
