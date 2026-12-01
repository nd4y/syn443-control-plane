package localtrial

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/nd4y/syn443-control-plane/contracts"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

type vectorPatch struct {
	Op, Path string
	Value    json.RawMessage
}
type vectors struct {
	SchemaVersion     int
	Documents         map[string]json.RawMessage
	CompiledCandidate string
	Hashes            map[string]string
	Window            struct{ LowerMs, UpperMs int64 }
	Cases             []struct {
		Name, Document          string
		Patch                   []vectorPatch
		SchemaValid, ModelValid bool
	}
}

func fixture(t *testing.T) (vectors, Trial, PermitClaims, CurrentBinding, Window) {
	t.Helper()
	raw, err := contracts.Files.ReadFile("v1/local-trial-vectors.json")
	var f vectors
	if err != nil || json.Unmarshal(raw, &f) != nil || f.SchemaVersion != 1 || len(f.Cases) != 36 {
		t.Fatal("local trial fixture inventory")
	}
	trial, err := DecodeTrial(f.Documents["trial"])
	if err != nil {
		t.Fatal("local trial fixture")
	}
	permit, err := DecodePermitClaims(f.Documents["permit"])
	if err != nil {
		t.Fatal("local trial permit fixture")
	}
	c := CurrentBinding{TrialID: trial.TrialID, OwnDevice: trial.TargetDevice, KeyThumbprint: trial.KeyThumbprint,
		ServiceAuthority: trial.ServiceAuthority, AuthorizationBinding: trial.AuthorizationBinding,
		SecurityEpoch: trial.SecurityEpoch, RevocationFloor: trial.RevocationFloor,
		BaselinePolicyRevision: trial.BaselinePolicyRevision, BaselineEnvelopeHash: trial.BaselineEnvelopeHash,
		BaselineContentHash: trial.BaselineContentHash, CandidateContentHash: trial.CandidateContentHash,
		ProposalHash: trial.ProposalHash, TrialAuthorityNotBeforeMs: trial.CreatedAtMs - 1000,
		TrialAuthorityUntilMs: trial.CreatedAtMs + 300000, BaselineNotBeforeMs: trial.CreatedAtMs - 1000,
		BaselineOfflineUntilMs: trial.CreatedAtMs + 300000, BaselineAuthorityUntilMs: trial.CreatedAtMs + 300000}
	return f, trial, permit, c, Window{f.Window.LowerMs, f.Window.UpperMs}
}

func document(t *testing.T, raw []byte) any {
	t.Helper()
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var value any
	if d.Decode(&value) != nil {
		t.Fatal("synthetic JSON")
	}
	return value
}

func patched(t *testing.T, raw []byte, patches []vectorPatch) []byte {
	t.Helper()
	value := document(t, raw)
	for _, patch := range patches {
		parts := strings.Split(strings.TrimPrefix(patch.Path, "/"), "/")
		object := value.(map[string]any)
		for _, part := range parts[:len(parts)-1] {
			object = object[part].(map[string]any)
		}
		key := parts[len(parts)-1]
		if patch.Op == "remove" {
			delete(object, key)
		} else if patch.Op == "add" || patch.Op == "replace" {
			object[key] = document(t, patch.Value)
		} else {
			t.Fatal("synthetic patch")
		}
	}
	out, _ := json.Marshal(value)
	return out
}

func TestLocalTrialSharedVectorsMatchClosedSchemaAndModel(t *testing.T) {
	f, _, _, _, _ := fixture(t)
	raw, err := contracts.Files.ReadFile("v1/local-trial.schema.json")
	if err != nil {
		t.Fatal("local trial schema")
	}
	compiler := jsonschema.NewCompiler()
	id := "https://syn443.example/contracts/v1/local-trial.schema.json"
	if compiler.AddResource(id, document(t, raw)) != nil {
		t.Fatal("local trial schema resource")
	}
	schemas := map[string]*jsonschema.Schema{}
	for _, name := range []string{"trial", "permit"} {
		compiled, err := compiler.Compile(id + "#/$defs/" + name)
		if err != nil {
			t.Fatal("local trial schema compilation")
		}
		schemas[name] = compiled
	}
	seen := map[string]bool{}
	for _, row := range f.Cases {
		if seen[row.Name] || schemas[row.Document] == nil {
			t.Fatal("local trial case inventory")
		}
		seen[row.Name] = true
		t.Run(row.Name, func(t *testing.T) {
			raw := patched(t, f.Documents[row.Document], row.Patch)
			if (schemas[row.Document].Validate(document(t, raw)) == nil) != row.SchemaValid {
				t.Fatal("local trial schema outcome")
			}
			var err error
			if row.Document == "trial" {
				_, err = DecodeTrial(raw)
			} else {
				_, err = DecodePermitClaims(raw)
			}
			if (err == nil) != row.ModelValid {
				t.Fatal("local trial model outcome")
			}
		})
	}
}

func TestLocalTrialExactCurrentBindingsAndWholeWindow(t *testing.T) {
	_, trial, permit, current, clock := fixture(t)
	if ValidateForCurrent(permit, trial, current, clock) != nil {
		t.Fatal("current local trial rejected")
	}
	other := identity.Hash([]byte("synthetic-other-binding"))
	changes := []func(*CurrentBinding){
		func(c *CurrentBinding) { c.TrialID = other }, func(c *CurrentBinding) { c.OwnDevice = "syntheticOther01" },
		func(c *CurrentBinding) { c.KeyThumbprint = other }, func(c *CurrentBinding) { c.ServiceAuthority = other },
		func(c *CurrentBinding) { c.AuthorizationBinding = other }, func(c *CurrentBinding) { c.SecurityEpoch++ },
		func(c *CurrentBinding) { c.RevocationFloor++ }, func(c *CurrentBinding) { c.BaselinePolicyRevision++ },
		func(c *CurrentBinding) { c.BaselineEnvelopeHash = other }, func(c *CurrentBinding) { c.BaselineContentHash = other },
		func(c *CurrentBinding) { c.CandidateContentHash = other }, func(c *CurrentBinding) { c.ProposalHash = other },
	}
	for _, change := range changes {
		bad := current
		change(&bad)
		if ValidateForCurrent(permit, trial, bad, clock) != ErrInvalid {
			t.Fatal("foreign local trial binding accepted")
		}
	}
	badTrial := trial
	badTrial.ProposalHash = other
	if ValidateForCurrent(permit, badTrial, current, clock) != ErrInvalid {
		t.Fatal("changed expected trial accepted")
	}
	for _, bad := range []Window{{0, clock.UpperMs}, {-1, clock.UpperMs}, {clock.UpperMs, clock.LowerMs},
		{permit.IssuedAtMs - 1, clock.UpperMs}, {clock.LowerMs, trial.TrialUntilMs},
		{clock.LowerMs, trial.RestoreUntilMs}, {clock.LowerMs, MaxInteger + 1}} {
		if ValidateForCurrent(permit, trial, current, bad) != ErrInvalid {
			t.Fatal("untrusted local trial interval accepted")
		}
	}
}

func TestLocalTrialFixedCutoffsAndRestorationHeadroomCannotRenew(t *testing.T) {
	_, trial, permit, current, clock := fixture(t)
	original := permit
	for _, at := range []int64{permit.IssuedAtMs, trial.TrialUntilMs - 1} {
		if ValidateForCurrent(permit, trial, current, Window{at, at}) != nil || permit != original {
			t.Fatal("fixed local trial cutoff changed")
		}
	}
	for _, change := range []func(*CurrentBinding){
		func(c *CurrentBinding) { c.TrialAuthorityUntilMs = trial.TrialUntilMs },
		func(c *CurrentBinding) { c.BaselineOfflineUntilMs = trial.RestoreUntilMs },
		func(c *CurrentBinding) { c.BaselineAuthorityUntilMs = trial.RestoreUntilMs },
		func(c *CurrentBinding) { c.TrialAuthorityNotBeforeMs = trial.CreatedAtMs + 1 },
		func(c *CurrentBinding) { c.BaselineNotBeforeMs = trial.CreatedAtMs + 1 },
		func(c *CurrentBinding) { c.TrialAuthorityUntilMs = MaxInteger + 1 },
		func(c *CurrentBinding) { c.BaselineOfflineUntilMs = 0 },
		func(c *CurrentBinding) { c.BaselineAuthorityUntilMs = -1 },
	} {
		bad := current
		change(&bad)
		if ValidateForCurrent(permit, trial, bad, clock) != ErrInvalid {
			t.Fatal("local trial restoration boundary accepted")
		}
	}
	current.TrialAuthorityUntilMs = trial.TrialUntilMs + 1
	current.BaselineOfflineUntilMs, current.BaselineAuthorityUntilMs = trial.RestoreUntilMs+1, trial.RestoreUntilMs+1
	if ValidateForCurrent(permit, trial, current, clock) != nil {
		t.Fatal("strict local trial headroom rejected")
	}
	if ValidateForCurrent(permit, trial, current, Window{trial.TrialUntilMs, trial.TrialUntilMs}) != ErrInvalid {
		t.Fatal("expired local trial was renewed")
	}
}

func TestLocalTrialDecodeRejectsMalformedMissingNullAndOversizedDocuments(t *testing.T) {
	f, trial, permit, current, clock := fixture(t)
	for _, name := range []string{"trial", "permit"} {
		compact, _ := json.Marshal(document(t, f.Documents[name]))
		for _, size := range []int{MaxDocumentBytes, MaxDocumentBytes + 1} {
			padded := append(append([]byte(nil), compact...), bytes.Repeat([]byte(" "), size-len(compact))...)
			var err error
			if name == "trial" {
				_, err = DecodeTrial(padded)
			} else {
				_, err = DecodePermitClaims(padded)
			}
			if (err == nil) != (size == MaxDocumentBytes) {
				t.Fatal("exact local trial document byte bound changed")
			}
		}
		for _, raw := range [][]byte{nil, []byte("null"), []byte("[]"), []byte("{}"), []byte("true"), []byte("{"),
			[]byte(string(f.Documents[name]) + "{}"), []byte(strings.Repeat(" ", MaxDocumentBytes+1)),
			bytes.Replace(f.Documents[name], []byte(`"schemaVersion": 1`), []byte(`"schemaVersion": 1, "schemaVersion": 1`), 1),
			bytes.Replace(f.Documents[name], []byte(`"schemaVersion": 1`), []byte(`"schemaVersion": 1.0`), 1),
			bytes.Replace(f.Documents[name], []byte(`"schemaVersion": 1`), []byte(`"schemaVersion": 1e0`), 1)} {
			var err error
			if name == "trial" {
				_, err = DecodeTrial(raw)
			} else {
				_, err = DecodePermitClaims(raw)
			}
			if err != ErrInvalid {
				t.Fatal("malformed local trial document accepted")
			}
		}
		var object map[string]json.RawMessage
		_ = json.Unmarshal(f.Documents[name], &object)
		for key := range object {
			for _, op := range []string{"remove", "replace"} {
				raw := patched(t, f.Documents[name], []vectorPatch{{Op: op, Path: "/" + key, Value: json.RawMessage("null")}})
				var err error
				if name == "trial" {
					_, err = DecodeTrial(raw)
				} else {
					_, err = DecodePermitClaims(raw)
				}
				if err != ErrInvalid {
					t.Fatal("missing or null local trial field accepted")
				}
			}
		}
	}
	permit.Scope = "configure"
	if ValidateForCurrent(permit, trial, current, clock) != ErrInvalid {
		t.Fatal("ordinary action accepted")
	}
}

func TestLocalTrialHashAndCompiledBytesAreExact(t *testing.T) {
	f, trial, _, _, _ := fixture(t)
	hash, err := TrialHash(trial)
	if err != nil || hash != f.Hashes["trial"] || contentHash([]byte(f.CompiledCandidate)) != f.Hashes["compiledCandidate"] ||
		MatchCompiledCandidate(trial, []byte(f.CompiledCandidate)) != nil {
		t.Fatal("shared local trial hash mismatch")
	}
	pretty, _ := json.MarshalIndent(trial, "", "  ")
	decoded, err := DecodeTrial(pretty)
	second, hashErr := TrialHash(decoded)
	if err != nil || hashErr != nil || second != hash {
		t.Fatal("closed canonical local trial hash changed")
	}
	for _, badHash := range []string{identity.Hash([]byte(f.CompiledCandidate)), strings.ToUpper(trial.CandidateContentHash)} {
		bad := trial
		bad.CandidateContentHash = badHash
		if bad.Validate() != ErrInvalid {
			t.Fatal("wrong engine content hash domain accepted")
		}
	}
	for _, raw := range [][]byte{nil, []byte(f.CompiledCandidate + " "), []byte{0xc3, 0x28}, bytes.Repeat([]byte("x"), MaxCandidateBytes+1)} {
		if MatchCompiledCandidate(trial, raw) != ErrInvalid {
			t.Fatal("different or unbounded candidate bytes accepted")
		}
	}
	maximum := bytes.Repeat([]byte("x"), MaxCandidateBytes)
	trial.CandidateContentHash = contentHash(maximum)
	if MatchCompiledCandidate(trial, maximum) != nil {
		t.Fatal("exact candidate byte bound rejected")
	}
	for _, raw := range [][]byte{bytes.Repeat([]byte("x"), MaxCandidateBytes+1), {0xc3, 0x28}} {
		bad := trial
		bad.CandidateContentHash = contentHash(raw)
		if MatchCompiledCandidate(bad, raw) != ErrInvalid {
			t.Fatal("candidate hash bypassed byte or UTF-8 bound")
		}
	}
	trial.Action = "publish"
	if hash, err := TrialHash(trial); err != ErrInvalid || hash != "" || MatchCompiledCandidate(trial, maximum) != ErrInvalid {
		t.Fatal("invalid local trial acquired a hash")
	}
}

func TestLocalTrialModelsNeverExposeOrDecodeTrustedAuthority(t *testing.T) {
	_, trial, permit, current, clock := fixture(t)
	for _, value := range []any{trial, permit, current, clock} {
		text := fmt.Sprintf("%v %+v %#v", value, value, value)
		if !strings.Contains(text, "redacted") || strings.Contains(text, trial.TargetDevice) || strings.Contains(text, trial.CandidateContentHash) {
			t.Fatal("local trial formatting disclosed a binding")
		}
	}
	for _, value := range []any{current, clock} {
		raw, _ := json.Marshal(value)
		if string(raw) != "{}" {
			t.Fatal("trusted local trial inputs entered wire")
		}
	}
	var untrusted CurrentBinding
	_ = json.Unmarshal([]byte(`{"OwnDevice":"syntheticTrial01","TrialAuthorityUntilMs":9007199254740991}`), &untrusted)
	if untrusted != (CurrentBinding{}) || ValidateForCurrent(permit, trial, untrusted, clock) != ErrInvalid {
		t.Fatal("wire created trusted local trial authority")
	}
}
