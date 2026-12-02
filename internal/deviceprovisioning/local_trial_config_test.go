package deviceprovisioning

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/configuration"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/localtrial"
)

func pureTrialConfigAdmission(t *testing.T) LocalTrialConfigAdmission {
	t.Helper()
	capabilitiesHash, err := configuration.PreviewCapabilitiesHash([]string{"vless"})
	if err != nil {
		t.Fatal(err)
	}
	digest := func(s string) string { return identity.Hash([]byte(s)) }
	now := int64(1900000000000)
	return LocalTrialConfigAdmission{ID: digest("admission"), Actor: digest("actor"), Action: localtrial.Action, PreviewID: digest("preview"), PreviewHash: digest("preview bytes"), Owner: digest("owner"), GrantHash: digest("grant"), CapabilitiesHash: capabilitiesHash, GrantIncarnation: 1,
		CreatedAtMs: now, TrialUntilMs: now + 60000, RestoreUntilMs: now + 90000,
		Binding: localtrial.CurrentBinding{TrialID: digest("trial"), OwnDevice: "synthetic-device", KeyThumbprint: digest("key"), ServiceAuthority: digest("service"), AuthorizationBinding: digest("authorization"), SecurityEpoch: 2, RevocationFloor: 1, BaselinePolicyRevision: 3, BaselineEnvelopeHash: digest("baseline"), BaselineContentHash: strings.Repeat("a", 64), ProposalHash: digest("proposal"), TrialAuthorityNotBeforeMs: now - 1000, TrialAuthorityUntilMs: now + 180000, BaselineNotBeforeMs: now - 1000, BaselineOfflineUntilMs: now + 3600000, BaselineAuthorityUntilMs: now + 3600000}}
}

func TestLocalTrialConfigRejectsUninstalledOwner(t *testing.T) {
	for _, owner := range []*LocalTrialConfigApprover{nil, {}} {
		result, err := owner.Approve(context.Background(), identity.Hash([]byte("admission")), time.Now())
		if err == nil || result != (LocalTrialConfigApproval{}) {
			t.Fatal("uninstalled owner returned approval")
		}
	}
	if _, err := NewLocalTrialConfigApprover(context.Background(), nil, nil, "", nil, nil, nil); err == nil {
		t.Fatal("missing dependencies installed")
	}
}

func TestLocalTrialConfigPreservesExactImmutableAuthority(t *testing.T) {
	a := pureTrialConfigAdmission(t)
	before := a
	trial := a.trial(strings.Repeat("b", 64))
	at := time.UnixMilli(a.CreatedAtMs + 1)
	if a.current(trial, at) != nil || a != before || trial.CandidateContentHash == a.Binding.CandidateContentHash {
		t.Fatal("compiler binding mutated captured authority")
	}
	for _, change := range []func(*localtrial.Trial){
		func(v *localtrial.Trial) { v.TrialID = identity.Hash([]byte("foreign")) }, func(v *localtrial.Trial) { v.TargetDevice = "foreign-device" },
		func(v *localtrial.Trial) { v.KeyThumbprint = identity.Hash([]byte("foreign")) }, func(v *localtrial.Trial) { v.ServiceAuthority = identity.Hash([]byte("foreign")) },
		func(v *localtrial.Trial) { v.AuthorizationBinding = identity.Hash([]byte("foreign")) }, func(v *localtrial.Trial) { v.SecurityEpoch++ },
		func(v *localtrial.Trial) { v.RevocationFloor++ }, func(v *localtrial.Trial) { v.BaselinePolicyRevision++ },
		func(v *localtrial.Trial) { v.BaselineEnvelopeHash = identity.Hash([]byte("foreign")) }, func(v *localtrial.Trial) { v.BaselineContentHash = strings.Repeat("c", 64) },
		func(v *localtrial.Trial) { v.ProposalHash = identity.Hash([]byte("foreign")) },
		func(v *localtrial.Trial) { v.TrialUntilMs += 1000; v.RestoreUntilMs += 1000 },
	} {
		copy := trial
		change(&copy)
		if a.current(copy, at) == nil {
			t.Fatal("foreign authority accepted")
		}
	}
}

func TestLocalTrialConfigRequiresOriginalCutoffsAndRestoreHeadroom(t *testing.T) {
	a := pureTrialConfigAdmission(t)
	trial := a.trial(strings.Repeat("b", 64))
	for _, at := range []int64{a.CreatedAtMs - 1, a.TrialUntilMs, a.RestoreUntilMs} {
		if a.current(trial, time.UnixMilli(at)) == nil {
			t.Fatal("expired or premature approval")
		}
	}
	for _, change := range []func(*LocalTrialConfigAdmission){
		func(v *LocalTrialConfigAdmission) { v.Binding.TrialAuthorityUntilMs = v.TrialUntilMs },
		func(v *LocalTrialConfigAdmission) { v.Binding.BaselineOfflineUntilMs = v.RestoreUntilMs },
		func(v *LocalTrialConfigAdmission) { v.Binding.BaselineAuthorityUntilMs = v.RestoreUntilMs },
		func(v *LocalTrialConfigAdmission) { v.Binding.BaselineNotBeforeMs = v.CreatedAtMs + 1 },
		func(v *LocalTrialConfigAdmission) { v.TrialUntilMs = v.CreatedAtMs + 120001 },
	} {
		copy := a
		change(&copy)
		if copy.current(copy.trial(trial.CandidateContentHash), time.UnixMilli(a.CreatedAtMs)) == nil {
			t.Fatal("cutoff or rollback headroom accepted")
		}
	}
}

func TestLocalTrialConfigRedactsAuthorityAndUnsignedApproval(t *testing.T) {
	a := pureTrialConfigAdmission(t)
	approval := LocalTrialConfigApproval{Trial: a.trial(strings.Repeat("b", 64)), ApprovalHash: identity.Hash([]byte("approval"))}
	for _, v := range []any{a, approval, &LocalTrialConfigApprover{}} {
		for _, format := range []string{"%v", "%+v", "%#v"} {
			out := fmt.Sprintf(format, v)
			if !strings.Contains(out, "redacted") || strings.Contains(out, a.Actor) || strings.Contains(out, a.Binding.OwnDevice) || strings.Contains(out, approval.ApprovalHash) {
				t.Fatal("private authority leaked")
			}
		}
	}
	for _, v := range []any{a, approval} {
		raw, err := json.Marshal(v)
		if err != nil || string(raw) != "{}" {
			t.Fatal("private owner became wire authority")
		}
	}
}
