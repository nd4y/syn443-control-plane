package policy

import (
	"crypto/ecdsa"
	"encoding/json"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/localtrial"
)

// Local-trial documents have their own 2048/4096 limits. The LOG-07 signing
// wrapper is deliberately not reused: its 1024-byte cap rejects a valid trial.
func signLocalTrialClaims(claims any, kid, kind string, key *ecdsa.PrivateKey) (string, error) {
	if !identifier.MatchString(kid) || !validSupportReconnectSigner(key) {
		return "", localtrial.ErrInvalid
	}
	raw, err := json.Marshal(claims)
	if err != nil {
		return "", localtrial.ErrInvalid
	}
	body, err := Canonical(raw)
	if err != nil || len(body) > localtrial.MaxDocumentBytes {
		return "", localtrial.ErrInvalid
	}
	compact, err := signDocument(body, kid, kind, key)
	if err != nil || len(compact) > localtrial.MaxSignedBytes {
		return "", localtrial.ErrInvalid
	}
	return compact, nil
}

// IssueLocalTrialApproval requires CONFIG-owned retained evidence and current
// authenticated admission. The owner must persist the first compact and audit
// atomically; calling a signing primitive alone does not establish custody.
func IssueLocalTrialApproval(t localtrial.Trial, b localtrial.ApprovalBinding, kid string, key *ecdsa.PrivateKey, w localtrial.Window) (string, error) {
	if !validSupportReconnectSigner(key) {
		return "", localtrial.ErrInvalid
	}
	hash, err := localtrial.TrialHash(t)
	if err != nil {
		return "", localtrial.ErrInvalid
	}
	a := localtrial.ApprovalClaims{SchemaVersion: 1, Audience: localtrial.ApprovalAudience, Scope: localtrial.Action,
		TrialHash: hash, AdmissionHash: b.AdmissionHash, ArtifactHash: b.ArtifactHash, ApprovedAtMs: w.LowerMs, ExpiresAtMs: b.UntilMs}
	if localtrial.ValidateApprovalForCurrent(a, t, b, w) != nil {
		return "", localtrial.ErrInvalid
	}
	compact, err := signLocalTrialClaims(a, kid, localtrial.ApprovalType, key)
	if err != nil {
		return "", localtrial.ErrInvalid
	}
	return compact, nil
}

func VerifyLocalTrialApproval(compact string, t localtrial.Trial, b localtrial.ApprovalBinding, w localtrial.Window, roots map[string]*ecdsa.PublicKey) (localtrial.ApprovalClaims, error) {
	if len(roots) > 8 || !validSupportReconnectRoots(roots) {
		return localtrial.ApprovalClaims{}, localtrial.ErrInvalid
	}
	raw, err := verifiedDocument(compact, roots, localtrial.ApprovalType, localtrial.MaxSignedBytes)
	if err != nil {
		return localtrial.ApprovalClaims{}, localtrial.ErrInvalid
	}
	a, err := localtrial.DecodeApprovalClaims(raw)
	if err != nil || localtrial.ValidateApprovalForCurrent(a, t, b, w) != nil {
		return localtrial.ApprovalClaims{}, localtrial.ErrInvalid
	}
	return a, nil
}

// IssueLocalTrialPermit accepts only an actual verified CONFIG compact. An
// unsigned artifact hash, ordinary policy or preview cannot substitute for it.
// The existing device PermitClaims wire and all absolute cutoffs are unchanged.
func IssueLocalTrialPermit(t localtrial.Trial, firstApproval string, b localtrial.ApprovalBinding, w localtrial.Window,
	configRoots map[string]*ecdsa.PublicKey, kid string, key *ecdsa.PrivateKey) (string, error) {
	if len(configRoots) > 8 || !validSupportReconnectSigner(key) || !validSupportReconnectRoots(configRoots) {
		return "", localtrial.ErrInvalid
	}
	if _, ok := configRoots[kid]; ok {
		return "", localtrial.ErrInvalid
	}
	for _, root := range configRoots {
		if key.PublicKey.Equal(root) {
			return "", localtrial.ErrInvalid
		}
	}
	a, err := VerifyLocalTrialApproval(firstApproval, t, b, w, configRoots)
	if err != nil {
		return "", localtrial.ErrInvalid
	}
	p := localtrial.PermitClaims{SchemaVersion: 1, Audience: localtrial.PermitAudience, Scope: localtrial.Action,
		TrialHash: a.TrialHash, IssuedAtMs: w.LowerMs, Trial: t}
	if localtrial.ValidateForCurrent(p, t, b.Current, w) != nil || p.IssuedAtMs < a.ApprovedAtMs {
		return "", localtrial.ErrInvalid
	}
	compact, err := signLocalTrialClaims(p, kid, localtrial.PermitType, key)
	if err != nil {
		return "", localtrial.ErrInvalid
	}
	return compact, nil
}

type VerifiedLocalTrialIssuance struct {
	Claims       localtrial.PermitClaims `json:"-"`
	ApprovalHash string                  `json:"-"`
	PermitHash   string                  `json:"-"`
}

func (VerifiedLocalTrialIssuance) String() string     { return "LocalTrialIssuance([redacted])" }
func (v VerifiedLocalTrialIssuance) GoString() string { return v.String() }

// Both compacts come from first-record custody. Current trust roots and current
// authority must be checked again; historical signature validity is insufficient.
func VerifyLocalTrialIssuance(compact, firstApproval string, t localtrial.Trial, b localtrial.ApprovalBinding, w localtrial.Window,
	configRoots, policyRoots map[string]*ecdsa.PublicKey) (VerifiedLocalTrialIssuance, error) {
	zero := VerifiedLocalTrialIssuance{}
	if len(configRoots) > 8 || len(policyRoots) > 8 || !distinctSupportArchiveRoots(configRoots, policyRoots) {
		return zero, localtrial.ErrInvalid
	}
	a, err := VerifyLocalTrialApproval(firstApproval, t, b, w, configRoots)
	if err != nil {
		return zero, localtrial.ErrInvalid
	}
	p, err := VerifyLocalTrialPermit(compact, t, b.Current, w, policyRoots)
	if err != nil || p.IssuedAtMs < a.ApprovedAtMs {
		return zero, localtrial.ErrInvalid
	}
	return VerifiedLocalTrialIssuance{Claims: p, ApprovalHash: identity.Hash([]byte(firstApproval)), PermitHash: identity.Hash([]byte(compact))}, nil
}
