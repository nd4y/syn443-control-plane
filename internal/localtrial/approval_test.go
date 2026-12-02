package localtrial

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/nd4y/syn443-control-plane/internal/identity"
)

func approvalFixture(t *testing.T) (Trial, ApprovalClaims, ApprovalBinding, Window) {
	_, trial, _, current, w := fixture(t)
	hash, _ := TrialHash(trial)
	b := ApprovalBinding{identity.Hash([]byte("authenticated admission")), identity.Hash([]byte("retained artifact")), trial.TrialUntilMs, current}
	a := ApprovalClaims{1, ApprovalAudience, Action, hash, b.AdmissionHash, b.ArtifactHash, w.LowerMs, b.UntilMs}
	return trial, a, b, w
}
func TestLocalTrialApprovalBindsExactRetainedArtifactAndAdmission(t *testing.T) {
	trial, a, b, w := approvalFixture(t)
	before := b
	if ValidateApprovalForCurrent(a, trial, b, w) != nil || b != before {
		t.Fatal("valid original approval")
	}
	for _, change := range []func(*ApprovalBinding){
		func(v *ApprovalBinding) { v.AdmissionHash = identity.Hash([]byte("other admission")) },
		func(v *ApprovalBinding) { v.ArtifactHash = identity.Hash([]byte("other artifact")) },
		func(v *ApprovalBinding) { v.Current.OwnDevice = "other-device" },
		func(v *ApprovalBinding) { v.Current.BaselineEnvelopeHash = identity.Hash([]byte("other baseline")) },
		func(v *ApprovalBinding) { v.Current.SecurityEpoch++ },
		func(v *ApprovalBinding) { v.Current.RevocationFloor++ },
	} {
		bad := b
		change(&bad)
		if ValidateApprovalForCurrent(a, trial, bad, w) == nil {
			t.Fatal("substituted authority")
		}
	}
}
func TestLocalTrialApprovalRejectsRenewalAndEveryCutoffEquality(t *testing.T) {
	trial, a, b, w := approvalFixture(t)
	for _, bad := range []Window{{a.ApprovedAtMs - 1, w.UpperMs}, {w.LowerMs, a.ExpiresAtMs}, {w.UpperMs, w.LowerMs - 1}, {0, 0}} {
		if ValidateApprovalForCurrent(a, trial, b, bad) == nil {
			t.Fatal("invalid trusted interval")
		}
	}
	for _, change := range []func(*ApprovalBinding){
		func(v *ApprovalBinding) { v.UntilMs++ }, func(v *ApprovalBinding) { v.Current.TrialAuthorityUntilMs = trial.TrialUntilMs },
		func(v *ApprovalBinding) { v.Current.BaselineOfflineUntilMs = trial.RestoreUntilMs },
		func(v *ApprovalBinding) { v.Current.BaselineAuthorityUntilMs = trial.RestoreUntilMs },
	} {
		bad := b
		change(&bad)
		if ValidateApprovalForCurrent(a, trial, bad, w) == nil {
			t.Fatal("renewed or insufficient authority")
		}
	}
	bad := a
	bad.ExpiresAtMs++
	if ValidateApprovalForCurrent(bad, trial, b, w) == nil {
		t.Fatal("extended signed approval")
	}
}
func TestLocalTrialApprovalClosedDecoderRejectsUnsignedAndMalformedClaims(t *testing.T) {
	_, a, _, _ := approvalFixture(t)
	raw, _ := json.Marshal(a)
	got, err := DecodeApprovalClaims(raw)
	if err != nil || got != a {
		t.Fatal("valid approval decode")
	}
	var fields map[string]any
	_ = json.Unmarshal(raw, &fields)
	for key := range fields {
		copy := make(map[string]any)
		for k, v := range fields {
			copy[k] = v
		}
		delete(copy, key)
		bad, _ := json.Marshal(copy)
		if _, err = DecodeApprovalClaims(bad); err == nil {
			t.Fatal("missing member")
		}
		copy[key] = nil
		bad, _ = json.Marshal(copy)
		if _, err = DecodeApprovalClaims(bad); err == nil {
			t.Fatal("null member")
		}
	}
	for _, bad := range []string{`{}`, strings.Replace(string(raw), `"scope":`, `"unknown":0,"scope":`, 1),
		strings.Replace(string(raw), `"schemaVersion":1`, `"schemaVersion":1,"schemaVersion":1`, 1),
		strings.Replace(string(raw), ApprovalAudience, PermitAudience, 1), strings.Repeat("x", MaxDocumentBytes+1)} {
		if _, err = DecodeApprovalClaims([]byte(bad)); err == nil {
			t.Fatal("malformed approval")
		}
	}
	bad := a
	bad.ArtifactHash += "="
	if bad.Validate() == nil {
		t.Fatal("padded digest")
	}
}
func TestLocalTrialApprovalPrivateBindingAndFormattingExposeNoAuthority(t *testing.T) {
	_, a, b, _ := approvalFixture(t)
	for _, v := range []any{a, b} {
		for _, format := range []string{"%v", "%+v", "%#v"} {
			out := fmt.Sprintf(format, v)
			if !strings.Contains(out, "redacted") || strings.Contains(out, a.AdmissionHash) {
				t.Fatal("authority formatting")
			}
		}
	}
	raw, _ := json.Marshal(b)
	if string(raw) != "{}" {
		t.Fatal("trusted binding serialized")
	}
}
