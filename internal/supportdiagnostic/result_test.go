package supportdiagnostic

import (
	"crypto/ecdsa"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/nd4y/syn443-control-plane/internal/supportdiagnostic/contract"
)

func TestAssignedRouteDiagnosticResultRejectsLocalAndUnboundedFields(t *testing.T) {
	hash := strings.Repeat("A", 43)
	r := contract.Result{SchemaVersion: 1, Action: Action, CommandID: hash, RequestHash: hash, PermitHash: hash,
		Outcome: "FALSE", Checks: []contract.CheckResult{{Outcome: "FALSE", Code: "dial_failed"}, {Outcome: "SKIPPED", Code: "not_checked"}}}
	raw, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := contract.DecodeResult(raw); err != nil || len(got.Checks) != 2 || got.Checks[1].Outcome != "SKIPPED" {
		t.Fatal("valid ordinal check observations rejected", err)
	}
	for name, edit := range map[string]func(string) string{
		"probe-target": func(s string) string {
			return strings.Replace(s, `"code":"dial_failed"`, `"code":"dial_failed","target":"fixture.example.invalid"`, 1)
		},
		"raw-error": func(s string) string { return strings.Replace(s, `"dial_failed"`, `"fixture.example.invalid"`, 1) },
		"local-timing": func(s string) string {
			return strings.Replace(s, `"schemaVersion":1`, `"schemaVersion":1,"sampledElapsedMs":2`, 1)
		},
		"leaf-id": func(s string) string {
			return strings.Replace(s, `"code":"dial_failed"`, `"code":"dial_failed","id":"synthetic-tls"`, 1)
		},
		"duplicate": func(s string) string {
			return strings.Replace(s, `"code":"dial_failed"`, `"code":"dial_failed","code":"dial_failed"`, 1)
		},
		"wrong-kind":         func(s string) string { return strings.Replace(s, `"code":"dial_failed"`, `"code":null`, 1) },
		"wrong-pair":         func(s string) string { return strings.Replace(s, `"dial_failed"`, `"not_checked"`, 1) },
		"impossible-outcome": func(s string) string { return strings.Replace(s, `"outcome":"FALSE"`, `"outcome":"TRUE"`, 1) },
		"too-long":           func(s string) string { return s + strings.Repeat(" ", contract.MaxDocumentBytes) },
	} {
		t.Run(name, func(t *testing.T) {
			changed := edit(string(raw))
			if changed == string(raw) {
				t.Fatal("negative fixture did not mutate")
			}
			if got, err := contract.DecodeResult([]byte(changed)); err == nil || got.Checks != nil {
				t.Fatal("invalid result or partial fields escaped")
			}
		})
	}
}

func TestAssignedRouteDiagnosticResultRequiresFirstPermitAndActualProfileSize(t *testing.T) {
	f := newRouteAssignmentFixture(t)
	c, authority, operator := diagnosticAuthorityFixture(f)
	live, err := VerifyActiveRouteForPermit(f.sign(t), f.roots, f.active, c, authority, f.now)
	if err != nil || live.CheckCount != 2 {
		t.Fatal("could not resolve leaf count from the actual signed route", err)
	}
	configKey, policyKey := diagnosticKey(t), diagnosticKey(t)
	configRoots := map[string]*ecdsa.PublicKey{"test-config-root": &configKey.PublicKey}
	policyRoots := map[string]*ecdsa.PublicKey{"test-policy-root": &policyKey.PublicKey}
	approval, err := policy.IssueSupportRouteDiagnosticApproval(c, operator, "test-config-root", configKey, f.now)
	if err != nil {
		t.Fatal(err)
	}
	first, err := policy.IssueSupportRouteDiagnosticPermit(c, approval, configRoots, live, operator, "test-policy-root", policyKey, f.now)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := contract.CommandHash(c)
	if err != nil {
		t.Fatal(err)
	}
	r := contract.Result{SchemaVersion: 1, Action: Action, CommandID: c.CommandID, RequestHash: digest,
		PermitHash: identity.Hash([]byte(first)), Outcome: "TRUE", Checks: []contract.CheckResult{{Outcome: "TRUE", Code: "ok"}, {Outcome: "TRUE", Code: "ok"}}}
	encode := func(r contract.Result) []byte {
		t.Helper()
		raw, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	if got, err := policy.VerifySupportRouteDiagnosticResult(encode(r), first, approval, c, live, operator, configRoots, policyRoots, f.now); err != nil || got.Outcome != "TRUE" || len(got.Checks) != 2 {
		t.Fatal("closed result did not match the first verified command", err)
	}
	for name, edit := range map[string]func(*contract.Result){
		"wrong count": func(r *contract.Result) { r.Checks = r.Checks[:1] },
		"command":     func(r *contract.Result) { r.CommandID = identity.Hash([]byte("foreign synthetic command")) },
		"request":     func(r *contract.Result) { r.RequestHash = identity.Hash([]byte("foreign synthetic request")) },
		"permit":      func(r *contract.Result) { r.PermitHash = identity.Hash([]byte("foreign synthetic permit")) },
	} {
		t.Run(name, func(t *testing.T) {
			changed := r
			edit(&changed)
			if got, err := policy.VerifySupportRouteDiagnosticResult(encode(changed), first, approval, c, live, operator,
				configRoots, policyRoots, f.now); err == nil || got.Checks != nil {
				t.Fatal("accepted a different report authority or count")
			}
		})
	}
	later := f.now.Add(time.Millisecond)
	second, err := policy.IssueSupportRouteDiagnosticPermit(c, approval, configRoots, live, operator, "test-policy-root", policyKey, later)
	if err != nil || second == first {
		t.Fatal("could not create different valid signed bytes for the same command", err)
	}
	if _, err := policy.VerifySupportRouteDiagnosticResult(encode(r), second, approval, c, live, operator, configRoots, policyRoots, later); err == nil {
		t.Fatal("a newer valid permit replaced the exact result binding")
	}
	if _, err := policy.VerifySupportRouteDiagnosticResult(encode(r), first, approval, c, live, operator, configRoots, policyRoots,
		time.UnixMilli(live.UntilMs)); err == nil {
		t.Fatal("accepted a report at the authority deadline")
	}
}
