package deviceprovisioning

import (
	"context"
	"crypto/ecdsa"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/localtrial"
	"github.com/nd4y/syn443-control-plane/internal/policy"
)

// Non-wire, independently authenticated current state and protected first
// records. No original receipt, ciphertext, engine bytes or CONFIG opener.
type LocalTrialPolicySnapshot struct {
	Admission       LocalTrialConfigAdmission `json:"-"`
	Trial           localtrial.Trial          `json:"-"`
	ArtifactHash    string                    `json:"-"`
	ApprovalUntilMs int64                     `json:"-"`
	Approval        LocalTrialFirstCompact    `json:"-"`
	Permit          LocalTrialFirstCompact    `json:"-"`
}

func (LocalTrialPolicySnapshot) String() string     { return "LocalTrialPolicySnapshot([redacted])" }
func (v LocalTrialPolicySnapshot) GoString() string { return v.String() }

// Current must authenticate the exact original receipt/own enrollment, original
// trial grant incarnation, current epoch/floor and acknowledged signed baseline,
// plus first approval/audit. CommitFirst must reacquire those same fences and
// actual restricted role in one bounded transaction, compare the complete
// expected snapshot, atomically retain the first permit+unique issue audit and
// read it back. No independent signer, expiry extension or snapshot substitution.
// Return bounded typed fields and at most4096 bytes per compact; no raw proof or
// executable input. Both calls require fresh authority, never a cached result. Production SQL and
// this owner capability are intentionally absent from startup in this stage.
type LocalTrialPolicyOwner interface {
	Current(context.Context, string, time.Time) (LocalTrialPolicySnapshot, error)
	CommitFirst(context.Context, LocalTrialPolicySnapshot, LocalTrialFirstCompact, time.Time) (LocalTrialFirstCompact, error)
}

type LocalTrialPolicyIssuer struct {
	owner                    LocalTrialPolicyOwner
	kid                      string
	key                      *ecdsa.PrivateKey
	configRoots, policyRoots map[string]*ecdsa.PublicKey
}

func (*LocalTrialPolicyIssuer) String() string     { return "LocalTrialPolicyIssuer([redacted])" }
func (v *LocalTrialPolicyIssuer) GoString() string { return v.String() }

func NewLocalTrialPolicyIssuer(owner LocalTrialPolicyOwner, kid string, key *ecdsa.PrivateKey, configRoots, policyRoots map[string]*ecdsa.PublicKey) (*LocalTrialPolicyIssuer, error) {
	if owner == nil {
		return nil, enrollment.ErrDenied
	}
	owned, policies, err := localTrialOwnedSigner(kid, key, policyRoots)
	if err != nil {
		return nil, err
	}
	configs, err := localTrialOwnedRoots(configRoots)
	if err != nil {
		return nil, err
	}
	for id, c := range configs {
		if policies[id] != nil {
			return nil, enrollment.ErrDenied
		}
		for _, p := range policies {
			if c.Equal(p) {
				return nil, enrollment.ErrDenied
			}
		}
	}
	return &LocalTrialPolicyIssuer{owner: owner, kid: kid, key: owned, configRoots: configs, policyRoots: policies}, nil
}

func (s LocalTrialPolicySnapshot) binding(id string, now time.Time) (localtrial.ApprovalBinding, error) {
	if s.Admission.ID != id || !s.Approval.valid(s.ArtifactHash) {
		return localtrial.ApprovalBinding{}, enrollment.ErrDenied
	}
	binding, err := localTrialApprovalBinding(s.Admission, s.Trial, s.ArtifactHash, s.ApprovalUntilMs)
	if err != nil || s.Admission.current(s.Trial, now) != nil {
		return localtrial.ApprovalBinding{}, enrollment.ErrDenied
	}
	return binding, nil
}
func sameLocalTrialPolicy(a, b LocalTrialPolicySnapshot) bool {
	a.Permit = LocalTrialFirstCompact{}
	b.Permit = LocalTrialFirstCompact{}
	return a == b
}

// Exact internal selector only. The first compact/audit is returned unchanged
// after a fresh post-commit read. An uncertain late commit never becomes success.
func (p *LocalTrialPolicyIssuer) Issue(ctx context.Context, id string, now time.Time) (string, error) {
	if p == nil || p.owner == nil || ctx == nil || ctx.Err() != nil || !configurationRequestID.MatchString(id) ||
		now.UnixMilli() < 1 || now.UnixMilli() > localtrial.MaxInteger-240000 {
		return "", enrollment.ErrDenied
	}
	step, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	started := time.Now()
	current := func() time.Time { return now.Add(time.Since(started)) }
	snapshot, err := p.owner.Current(step, id, current())
	if err != nil || step.Err() != nil {
		return "", enrollment.ErrDenied
	}
	binding, err := snapshot.binding(id, current())
	if err != nil {
		return "", err
	}
	window := func() localtrial.Window {
		at := current().UnixMilli()
		return localtrial.Window{LowerMs: at, UpperMs: at}
	}
	if _, err = policy.VerifyLocalTrialApproval(snapshot.Approval.Compact, snapshot.Trial, binding, window(), p.configRoots); err != nil {
		return "", enrollment.ErrDenied
	}
	row := snapshot.Permit
	if row == (LocalTrialFirstCompact{}) {
		compact, e := policy.IssueLocalTrialPermit(snapshot.Trial, snapshot.Approval.Compact, binding, window(), p.configRoots, p.kid, p.key)
		if e != nil {
			return "", enrollment.ErrDenied
		}
		digest := identity.Hash([]byte(compact))
		row = LocalTrialFirstCompact{compact, digest, snapshot.Approval.Hash, digest, 1}
	}
	verify := func(record LocalTrialFirstCompact) error {
		if !record.valid(snapshot.Approval.Hash) || step.Err() != nil {
			return enrollment.ErrDenied
		}
		_, e := policy.VerifyLocalTrialIssuance(record.Compact, snapshot.Approval.Compact, snapshot.Trial, binding, window(), p.configRoots, p.policyRoots)
		return e
	}
	if verify(row) != nil {
		return "", enrollment.ErrDenied
	}
	if snapshot.Permit == (LocalTrialFirstCompact{}) {
		row, err = p.owner.CommitFirst(step, snapshot, row, current())
		if err != nil || verify(row) != nil {
			return "", enrollment.ErrUnavailable
		}
	}
	// Also perform the fresh read for retries: possessing old first bytes never
	// revives a revoked grant, expired approval or changed session/baseline.
	after, err := p.owner.Current(step, id, current())
	if err != nil || !sameLocalTrialPolicy(snapshot, after) || after.Permit != row || step.Err() != nil {
		return "", enrollment.ErrUnavailable
	}
	if _, err = after.binding(id, current()); err != nil || verify(after.Permit) != nil {
		return "", enrollment.ErrUnavailable
	}
	return row.Compact, nil
}
