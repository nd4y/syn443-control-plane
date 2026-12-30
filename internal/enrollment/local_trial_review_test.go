package enrollment

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/localtrial"
)

func newReviewResponseFixture() (localTrialDeviceWitness, LocalTrialDeliveryResult) {
	hash := func(s string) string { return identity.Hash([]byte(s)) }
	const until = localtrial.MaxInteger
	const restore = until - 1
	const end = restore - 60000
	const start = end - 30000
	v := localTrialDeviceWitness{
		input:   localTrialDeviceWitnessInput{AdminIntentHash: hash("intent")},
		untilMs: end + 1, baselineOfflineUntilMs: until,
	}
	got := LocalTrialDeliveryResult{
		Review: LocalTrialDeliveryReview{
			AdmissionID: hash("accepted"), AdminIntentHash: v.input.AdminIntentHash, PreviewHash: hash("preview"),
			TrialAuthorityUntilMs: v.untilMs, BaselineAuthorityUntilMs: v.baselineOfflineUntilMs,
		},
		Trial: localtrial.Trial{
			SchemaVersion: 1, Action: localtrial.Action, Completion: localtrial.Completion,
			TrialID: hash("trial"), TargetDevice: "synthetic-mobile-holder-id", KeyThumbprint: hash("holder"),
			ServiceAuthority: hash("service"), AuthorizationBinding: hash("authority"),
			SecurityEpoch: 2, RevocationFloor: 1, BaselinePolicyRevision: 3, BaselineEnvelopeHash: hash("envelope"),
			BaselineContentHash: strings.Repeat("a", 64), CandidateContentHash: strings.Repeat("f", 64),
			ProposalHash: hash("proposed"), CreatedAtMs: start, TrialUntilMs: end, RestoreUntilMs: restore,
		},
		Permit: "permit-must-stay-private", Candidate: []byte("candidate-must-stay-private"),
	}
	return v, got
}

func TestLocalTrialReviewResponseIsClosedAndCannotReleaseCandidate(t *testing.T) {
	v, got := newReviewResponseFixture()
	raw, err := localTrialDeviceResponse(localTrialDeviceReviewPath, v, got)
	if err != nil || len(raw) > 1024 || !bytes.Equal(raw, bytes.TrimSpace(raw)) {
		t.Fatal("missing bounded review")
	}
	var fields map[string]json.RawMessage
	names := []string{"schemaVersion", "admissionId", "adminIntentHash", "previewHash", "proposalHash", "authorizationBinding", "candidateContentHash", "createdAtMs", "trialUntilMs", "restoreUntilMs", "trialAuthorityUntilMs", "baselineAuthorityUntilMs"}
	if identity.DecodeConfiguration(raw, &fields) != nil || len(fields) != len(names) {
		t.Fatal("unexpected response shape")
	}
	for _, key := range names {
		if fields[key] == nil {
			t.Fatal("missing review field", key)
		}
	}
	var view localTrialReviewView
	if err := identity.DecodeConfiguration(raw, &view); err != nil {
		t.Fatal("invalid review")
	}
	roundtrip, _ := json.Marshal(view)
	if !bytes.Equal(roundtrip, raw) || view.SchemaVersion != 1 || view.AdmissionID != got.Review.AdmissionID || view.CandidateContentHash != got.Trial.CandidateContentHash || view.BaselineAuthorityUntilMs != localtrial.MaxInteger {
		t.Fatal("review changed during projection")
	}
	changed := got
	changed.Permit = "other-private-permit"
	changed.Candidate = []byte("other-private-candidate")
	again, err := localTrialDeviceResponse(localTrialDeviceReviewPath, v, changed)
	if err != nil || !bytes.Equal(again, raw) {
		t.Fatal("opaque material escaped through metadata view")
	}
	for _, bad := range []string{"", localTrialDeviceWitnessPath, localTrialDeviceReviewPath + "/", localTrialDeviceReviewPath + "?delivery", localTrialDeviceDeliveryPath + "/"} {
		if out, err := localTrialDeviceResponse(bad, v, got); err == nil || out != nil {
			t.Fatal("unknown operation emitted bytes")
		}
	}
}

func TestLocalTrialReviewRejectsMissingBindingsAndUnsafeAuthority(t *testing.T) {
	v, got := newReviewResponseFixture()
	for _, change := range []func(*LocalTrialDeliveryResult){
		func(x *LocalTrialDeliveryResult) { x.Review = LocalTrialDeliveryReview{} },
		func(x *LocalTrialDeliveryResult) { x.Review.AdminIntentHash = identity.Hash([]byte("other")) },
		func(x *LocalTrialDeliveryResult) { x.Review.AdmissionID += "=" },
		func(x *LocalTrialDeliveryResult) { x.Review.PreviewHash += "\n" },
		func(x *LocalTrialDeliveryResult) { x.Trial.CandidateContentHash = strings.Repeat("X", 64) },
		func(x *LocalTrialDeliveryResult) { x.Trial.ProposalHash = "bad" },
		func(x *LocalTrialDeliveryResult) { x.Review.TrialAuthorityUntilMs-- },
		func(x *LocalTrialDeliveryResult) { x.Review.TrialAuthorityUntilMs++ },
		func(x *LocalTrialDeliveryResult) { x.Review.BaselineAuthorityUntilMs-- },
		func(x *LocalTrialDeliveryResult) { x.Review.BaselineAuthorityUntilMs++ },
	} {
		next := got
		change(&next)
		if out, err := localTrialDeviceResponse(localTrialDeviceReviewPath, v, next); err != ErrUnavailable || out != nil {
			t.Fatal("invalid proof yielded a response")
		}
	}
}

func TestLocalTrialReviewProjectionsHideAdmissionDuringFormatting(t *testing.T) {
	_, got := newReviewResponseFixture()
	view := localTrialReviewView{AdmissionID: got.Review.AdmissionID}
	for _, item := range []any{got.Review, &got.Review, view, &view, got, &got} {
		s := fmt.Sprintf("%v %+v %#v", item, item, item)
		if strings.Contains(s, got.Review.AdmissionID) || !strings.Contains(s, "redacted") {
			t.Fatal("unsafe review formatting")
		}
	}
	for _, item := range []any{got.Review, &got.Review, got, &got} {
		b, err := json.Marshal(item)
		if err != nil || string(b) != "{}" {
			t.Fatal("private projection became a public response")
		}
	}
}
