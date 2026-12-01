package supportstatus

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/nd4y/syn443-control-plane/contracts"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

type patch struct {
	Op    string
	Path  string
	Value json.RawMessage
}
type fixtures struct {
	SchemaVersion int
	NowMs         int64
	Documents     map[string]json.RawMessage
	Hashes        map[string]string
	Cases         []struct {
		Name        string
		Document    string
		Patch       []patch
		SchemaValid bool
		ModelValid  bool
	}
	Transitions []struct {
		Name       string
		PriorState string
		Event      string
		NowMs      int64
		ResultHash string
		Valid      bool
		State      string
	}
}

func loadFixtures(t *testing.T) fixtures {
	t.Helper()
	raw, err := contracts.Files.ReadFile("v1/support-status-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var f fixtures
	if json.Unmarshal(raw, &f) != nil || f.SchemaVersion != 1 || len(f.Cases) != 58 || len(f.Transitions) != 16 {
		t.Fatal("fixture inventory")
	}
	return f
}
func document(t *testing.T, raw []byte) any {
	t.Helper()
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var value any
	if err := d.Decode(&value); err != nil {
		t.Fatal(err)
	}
	return value
}
func patched(t *testing.T, raw []byte, changes []patch) []byte {
	t.Helper()
	value := document(t, raw)
	for _, change := range changes {
		parts := strings.Split(strings.TrimPrefix(change.Path, "/"), "/")
		object := value.(map[string]any)
		for _, part := range parts[:len(parts)-1] {
			object = object[part].(map[string]any)
		}
		key := parts[len(parts)-1]
		switch change.Op {
		case "remove":
			delete(object, key)
		case "replace", "add":
			object[key] = document(t, change.Value)
		default:
			t.Fatal("unsupported fixture patch")
		}
	}
	out, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return out
}
func modelError(t *testing.T, f fixtures, name string, raw []byte) error {
	t.Helper()
	c, err := DecodeCommand(f.Documents["command"])
	if err != nil {
		t.Fatal(err)
	}
	p, err := DecodePermitClaims(f.Documents["permit"])
	if err != nil {
		t.Fatal(err)
	}
	r, err := DecodeResult(f.Documents["result"])
	if err != nil {
		t.Fatal(err)
	}
	switch name {
	case "request":
		_, err = DecodeRequest(raw)
	case "command":
		_, err = DecodeCommand(raw)
	case "receipt":
		_, err = DecodeReceipt(raw)
	case "approval":
		var value ApprovalClaims
		value, err = DecodeApprovalClaims(raw)
		if err == nil {
			err = ValidateApprovalForCommand(value, c, f.NowMs)
		}
	case "permit":
		var value PermitClaims
		value, err = DecodePermitClaims(raw)
		if err == nil {
			err = ValidatePermitForCommand(value, c, f.NowMs)
		}
	case "result":
		var value Result
		value, err = DecodeResult(raw)
		if err == nil {
			err = ValidateResultForCommand(value, p, c, r.PermitHash, f.NowMs)
		}
	default:
		t.Fatal("unsupported fixture document")
	}
	return err
}

func TestSupportStatusConformance(t *testing.T) {
	f := loadFixtures(t)
	raw, err := contracts.Files.ReadFile("v1/support-status.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	schema := document(t, raw).(map[string]any)
	compiler := jsonschema.NewCompiler()
	id := schema["$id"].(string)
	if err := compiler.AddResource(id, schema); err != nil {
		t.Fatal(err)
	}
	compiled := map[string]*jsonschema.Schema{}
	for name := range f.Documents {
		compiled[name], err = compiler.Compile(id + "#/$defs/" + name)
		if err != nil {
			t.Fatal(err)
		}
	}
	names := map[string]bool{}
	for _, test := range f.Cases {
		if names[test.Name] {
			t.Fatal("duplicate fixture name")
		}
		names[test.Name] = true
		t.Run(test.Name, func(t *testing.T) {
			raw := patched(t, f.Documents[test.Document], test.Patch)
			if valid := compiled[test.Document].Validate(document(t, raw)) == nil; valid != test.SchemaValid {
				t.Fatalf("schema valid=%v, want %v", valid, test.SchemaValid)
			}
			if valid := modelError(t, f, test.Document, raw) == nil; valid != test.ModelValid {
				t.Fatalf("model valid=%v, want %v", valid, test.ModelValid)
			}
		})
	}
}

func TestSupportStatusClosedDecoding(t *testing.T) {
	f := loadFixtures(t)
	for name, raw := range f.Documents {
		t.Run(name, func(t *testing.T) {
			for label, invalid := range map[string][]byte{
				"empty": nil, "null": []byte("null"), "array": []byte("[]"),
				"oversize":    append(append([]byte{}, raw...), bytes.Repeat([]byte(" "), MaxDocumentBytes)...),
				"trailing":    append(append([]byte{}, raw...), []byte(" {}")...),
				"duplicate":   append([]byte(`{"schemaVersion":1,`), raw[1:]...),
				"case-folded": bytes.Replace(raw, []byte(`"schemaVersion"`), []byte(`"SchemaVersion"`), 1),
			} {
				t.Run(label, func(t *testing.T) {
					if modelError(t, f, name, invalid) == nil {
						t.Fatal("accepted malformed document")
					}
				})
			}
			var visit func(map[string]any, string)
			visit = func(object map[string]any, prefix string) {
				for key, value := range object {
					path := prefix + "/" + key
					for _, change := range []patch{{Op: "remove", Path: path}, {Op: "replace", Path: path, Value: json.RawMessage("null")}} {
						t.Run(change.Op+path, func(t *testing.T) {
							if modelError(t, f, name, patched(t, raw, []patch{change})) == nil {
								t.Fatal("accepted omitted/null field")
							}
						})
					}
					if child, ok := value.(map[string]any); ok {
						visit(child, path)
					}
				}
			}
			visit(document(t, raw).(map[string]any), "")
		})
	}
}

func TestSupportStatusTransitions(t *testing.T) {
	f := loadFixtures(t)
	c, _ := DecodeCommand(f.Documents["command"])
	base, _ := DecodeReceipt(f.Documents["receipt"])
	for _, test := range f.Transitions {
		t.Run(test.Name, func(t *testing.T) {
			prior := base
			prior.State = test.PriorState
			if prior.State == "completed" {
				prior.AcceptedAtMs = f.NowMs
				prior.ResultHash = f.Hashes["result"]
			}
			next, err := Transition(c, prior, test.Event, test.NowMs, test.ResultHash)
			if (err == nil) != test.Valid {
				t.Fatalf("valid=%v, want %v", err == nil, test.Valid)
			}
			if err != nil {
				return
			}
			if next.State != test.State || next.CommandID != base.CommandID || next.RequestHash != base.RequestHash {
				t.Fatal("changed immutable receipt binding/state")
			}
			if prior.State == "completed" && next != prior {
				t.Fatal("retry renewed receipt")
			}
			if next.State != "completed" && (next.ResultHash != "" || next.AcceptedAtMs != 0) {
				t.Fatal("non-result created a receipt")
			}
		})
	}
	wrong := base
	wrong.RequestHash = strings.Repeat("A", 43)
	if _, err := Transition(c, wrong, "complete", f.NowMs, f.Hashes["result"]); err == nil {
		t.Fatal("changed command accepted")
	}
	if _, err := Transition(c, base, "complete", c.RequestedAtMs-1, f.Hashes["result"]); err == nil {
		t.Fatal("time rollback accepted")
	}
}

func TestSupportStatusHashesAndRedaction(t *testing.T) {
	f := loadFixtures(t)
	c, _ := DecodeCommand(f.Documents["command"])
	r, _ := DecodeResult(f.Documents["result"])
	if hash, err := RequestHash(c); err != nil || hash != f.Hashes["command"] {
		t.Fatal("cross-language command hash mismatch")
	}
	if hash, err := ResultHash(r); err != nil || hash != f.Hashes["result"] {
		t.Fatal("cross-language result hash mismatch")
	}
	c.KeyThumbprint = strings.Repeat("A", 43)
	if hash, err := RequestHash(c); err != nil || hash == f.Hashes["command"] {
		t.Fatal("key not committed by request hash")
	}
	r.Snapshot.Network = "wifi"
	if hash, err := ResultHash(r); err != nil || hash == f.Hashes["result"] {
		t.Fatal("snapshot not committed by result hash")
	}
	for _, value := range []any{Request{}, c, ApprovalClaims{}, PermitClaims{}, r.Snapshot, r, Receipt{}} {
		if !strings.Contains(fmt.Sprintf("%v %#v", value, value), "redacted") || strings.Contains(fmt.Sprintf("%v %#v", value, value), c.CommandID) {
			t.Fatal("formatting leaked model")
		}
	}
}

func TestSupportStatusTemporalBoundaries(t *testing.T) {
	f := loadFixtures(t)
	c, _ := DecodeCommand(f.Documents["command"])
	p, _ := DecodePermitClaims(f.Documents["permit"])
	r, _ := DecodeResult(f.Documents["result"])
	r.CapturedAfterMs, r.CapturedBeforeMs = p.IssuedAtMs, p.IssuedAtMs
	if ValidateResultForCommand(r, p, c, r.PermitHash, p.IssuedAtMs) != nil {
		t.Fatal("exact issuance bound")
	}
	if ValidateResultForCommand(r, p, c, r.PermitHash, p.IssuedAtMs+MaxCaptureAgeMs) != nil {
		t.Fatal("maximum capture age")
	}
	if ValidateResultForCommand(r, p, c, r.PermitHash, p.IssuedAtMs+MaxCaptureAgeMs+1) == nil {
		t.Fatal("stale capture")
	}
	r.CapturedBeforeMs = r.CapturedAfterMs + MaxCaptureUncertaintyMs
	if ValidateResultForCommand(r, p, c, r.PermitHash, r.CapturedAfterMs+20000) != nil {
		t.Fatal("closed uncertainty/future bounds")
	}
	if ValidateResultForCommand(r, p, c, r.PermitHash, r.CapturedAfterMs+19999) == nil {
		t.Fatal("excess future uncertainty")
	}
	r.CapturedAfterMs, r.CapturedBeforeMs = p.ExpiresAtMs-1, p.ExpiresAtMs-1
	if ValidateResultForCommand(r, p, c, r.PermitHash, p.ExpiresAtMs-1) != nil {
		t.Fatal("last valid instant")
	}
	if ValidateResultForCommand(r, p, c, r.PermitHash, p.ExpiresAtMs) == nil {
		t.Fatal("exclusive expiry")
	}
	if ValidatePermitForCommand(p, c, 0) == nil || ValidatePermitForCommand(p, c, MaxInteger+1) == nil {
		t.Fatal("invalid trusted time")
	}
}
