package enrollment

import (
	"encoding/json"

	"github.com/nd4y/syn443-control-plane/internal/localtrial"
)

const localTrialDeviceReviewPath = "/v1/device/local-trial/review"

// LocalTrialDeliveryReview carries only facts from the same verified CONFIG
// admission as the signed trial. These fields cannot authorize activation.
type LocalTrialDeliveryReview struct {
	AdmissionID, AdminIntentHash, PreviewHash       string `json:"-"`
	TrialAuthorityUntilMs, BaselineAuthorityUntilMs int64  `json:"-"`
}

func (LocalTrialDeliveryReview) String() string     { return "LocalTrialDeliveryReview([redacted])" }
func (v LocalTrialDeliveryReview) GoString() string { return v.String() }

// The independent device UI matches these values against its original action
// and preview before it requests the candidate. A release must still carry a
// POLICY permit verified separately on the device.
type localTrialReviewView struct {
	SchemaVersion            int    `json:"schemaVersion"`
	AdmissionID              string `json:"admissionId"`
	AdminIntentHash          string `json:"adminIntentHash"`
	PreviewHash              string `json:"previewHash"`
	ProposalHash             string `json:"proposalHash"`
	AuthorizationBinding     string `json:"authorizationBinding"`
	CandidateContentHash     string `json:"candidateContentHash"`
	CreatedAtMs              int64  `json:"createdAtMs"`
	TrialUntilMs             int64  `json:"trialUntilMs"`
	RestoreUntilMs           int64  `json:"restoreUntilMs"`
	TrialAuthorityUntilMs    int64  `json:"trialAuthorityUntilMs"`
	BaselineAuthorityUntilMs int64  `json:"baselineAuthorityUntilMs"`
}

func (localTrialReviewView) String() string     { return "LocalTrialReviewView([redacted])" }
func (v localTrialReviewView) GoString() string { return v.String() }

// Only called after verification of the signed permit, compiled candidate and
// current baseline. No bytes from either document are copied into the review.
func localTrialReviewBody(v localTrialDeviceWitness, got LocalTrialDeliveryResult) ([]byte, error) {
	r, t := got.Review, got.Trial
	if !overlayDigest(r.AdmissionID) || !overlayDigest(r.PreviewHash) || !overlayDigest(r.AdminIntentHash) ||
		r.AdminIntentHash != v.input.AdminIntentHash || t.Validate() != nil ||
		r.TrialAuthorityUntilMs <= t.TrialUntilMs || r.TrialAuthorityUntilMs > min(v.untilMs, localtrial.MaxInteger) ||
		r.BaselineAuthorityUntilMs <= t.RestoreUntilMs || r.BaselineAuthorityUntilMs > min(v.baselineOfflineUntilMs, localtrial.MaxInteger) {
		return nil, ErrUnavailable
	}
	raw, err := json.Marshal(localTrialReviewView{
		SchemaVersion: 1, AdmissionID: r.AdmissionID, AdminIntentHash: r.AdminIntentHash, PreviewHash: r.PreviewHash,
		ProposalHash: t.ProposalHash, AuthorizationBinding: t.AuthorizationBinding, CandidateContentHash: t.CandidateContentHash,
		CreatedAtMs: t.CreatedAtMs, TrialUntilMs: t.TrialUntilMs, RestoreUntilMs: t.RestoreUntilMs,
		TrialAuthorityUntilMs: r.TrialAuthorityUntilMs, BaselineAuthorityUntilMs: r.BaselineAuthorityUntilMs,
	})
	if err != nil || len(raw) > 1024 {
		clear(raw)
		return nil, ErrUnavailable
	}
	return raw, nil
}
