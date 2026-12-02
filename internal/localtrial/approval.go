package localtrial

// These server-only claims have a distinct purpose. They never become an
// ordinary publication or replace independently authenticated current inputs.
const (
	ApprovalType     = "syn443-local-trial-approval+jws"
	ApprovalAudience = "syn443-local-trial-publisher"
)

type ApprovalClaims struct {
	SchemaVersion int    `json:"schemaVersion"`
	Audience      string `json:"audience"`
	Scope         string `json:"scope"`
	TrialHash     string `json:"trialHash"`
	AdmissionHash string `json:"admissionHash"`
	ArtifactHash  string `json:"artifactHash"`
	ApprovedAtMs  int64  `json:"approvedAtMs"`
	ExpiresAtMs   int64  `json:"expiresAtMs"`
}

// The owner computes AdmissionHash from the complete authenticated admission,
// never from a request field. ArtifactHash is the exact retained CONFIG plaintext
// digest. UntilMs is the original min(preview expiry, trial cutoff), not a TTL.
type ApprovalBinding struct {
	AdmissionHash string         `json:"-"`
	ArtifactHash  string         `json:"-"`
	UntilMs       int64          `json:"-"`
	Current       CurrentBinding `json:"-"`
}

func (ApprovalClaims) String() string      { return "LocalTrialApproval([unverified,redacted])" }
func (v ApprovalClaims) GoString() string  { return v.String() }
func (ApprovalBinding) String() string     { return "LocalTrialApprovalBinding([redacted])" }
func (v ApprovalBinding) GoString() string { return v.String() }

func (a ApprovalClaims) Validate() error {
	if a.SchemaVersion != 1 || a.Audience != ApprovalAudience || a.Scope != Action ||
		!digest(a.TrialHash) || !digest(a.AdmissionHash) || !digest(a.ArtifactHash) ||
		!timestamp(a.ApprovedAtMs) || !timestamp(a.ExpiresAtMs) || a.ExpiresAtMs <= a.ApprovedAtMs ||
		a.ExpiresAtMs-a.ApprovedAtMs > MaxTrialMs {
		return ErrInvalid
	}
	return nil
}

func ValidateApprovalForCurrent(a ApprovalClaims, t Trial, b ApprovalBinding, w Window) error {
	hash, err := TrialHash(t)
	if err != nil || a.Validate() != nil || !digest(b.AdmissionHash) || !digest(b.ArtifactHash) ||
		a.TrialHash != hash || a.AdmissionHash != b.AdmissionHash || a.ArtifactHash != b.ArtifactHash ||
		a.ExpiresAtMs != b.UntilMs || b.UntilMs > t.TrialUntilMs || a.ApprovedAtMs < t.CreatedAtMs ||
		w.UpperMs >= a.ExpiresAtMs {
		return ErrInvalid
	}
	// Reuse the complete current own-device/baseline/cutoff validation. These
	// transient unsigned claims are validation input only, never execution proof.
	p := PermitClaims{SchemaVersion: 1, Audience: PermitAudience, Scope: Action, TrialHash: hash, IssuedAtMs: a.ApprovedAtMs, Trial: t}
	return ValidateForCurrent(p, t, b.Current, w)
}

func DecodeApprovalClaims(raw []byte) (ApprovalClaims, error) {
	a, err := decode[ApprovalClaims](raw)
	if err != nil || a.Validate() != nil {
		return ApprovalClaims{}, ErrInvalid
	}
	return a, nil
}
