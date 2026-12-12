package deviceprovisioning

import (
	"context"
	"crypto/ecdsa"
	"database/sql"
	"sync/atomic"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/localtrial"
	"github.com/nd4y/syn443-control-plane/internal/policy"
)

// LocalTrialPolicyReadAuthority is independent of CONFIG. Capture authenticates
// the original receipt, MFA/DPoP, enrolled device and current signed baseline
// outside SQL locks. Lock must fence that evidence, the installed bootstrap,
// exact trial grant incarnation, original clock, epoch, floors and acknowledged
// baseline in the caller transaction. Neither method accepts an approval as
// authority or returns proof bytes. No CONFIG authority satisfies this port.
type LocalTrialPolicyReadAuthority interface {
	CapturePolicyAdmission(context.Context, string, time.Time) (LocalTrialConfigAdmission, error)
	LockPolicyAdmission(context.Context, *sql.Tx, LocalTrialConfigAdmission, time.Time) error
}

// LocalTrialPolicyProjectionStore must begin a restricted POLICY transaction
// and lock exactly one linked retention, approval and projection in that same
// transaction. It checks actual owner attribution, original scope/ciphertext
// digests, preview ticket and all foreign keys locally. Count is the exact
// audit multiplicity under the original custody rules. Never export a preview,
// ciphertext or candidate body. No production SQL capability is installed.
type LocalTrialPolicyProjectionStore interface {
	BeginPolicyRead(context.Context) (*sql.Tx, error)
	LockPolicyProjection(context.Context, *sql.Tx, LocalTrialConfigAdmission, time.Time) (LocalTrialPolicyProjection, error)
}

type LocalTrialPolicyAudit struct {
	ID                               int64  `json:"-"`
	Count                            int    `json:"-"`
	Actor, Action, Target, RequestID string `json:"-"`
	Outcome, BeforeHash, AfterHash   string `json:"-"`
}

func (LocalTrialPolicyAudit) String() string     { return "LocalTrialPolicyAudit([redacted])" }
func (v LocalTrialPolicyAudit) GoString() string { return v.String() }

func (r LocalTrialPolicyAudit) matches(a LocalTrialConfigAdmission, action, outcome, before, after string) bool {
	return r.ID > 0 && r.Count == 1 && r.RequestID == a.ID && r.Actor == a.Actor && r.Target == a.Binding.OwnDevice &&
		r.Action == action && r.Outcome == outcome && r.BeforeHash == before && r.AfterHash == after
}

// LocalTrialPolicyProjection contains only bounded, non-wire custody evidence.
// Its candidate hash is untrusted until the CONFIG signature is verified.
type LocalTrialPolicyProjection struct {
	AdmissionID, ScopeHash, CiphertextHash        string                `json:"-"`
	CandidateContentHash, TrialHash, ArtifactHash string                `json:"-"`
	Compact, CompactHash                          string                `json:"-"`
	PreviewExpiresAtMs, ApprovalUntilMs           int64                 `json:"-"`
	RetainedAtMs, AuthorityUntilMs                int64                 `json:"-"`
	Retention, Approval, Projection               LocalTrialPolicyAudit `json:"-"`
}

func (LocalTrialPolicyProjection) String() string     { return "LocalTrialPolicyProjection([redacted])" }
func (v LocalTrialPolicyProjection) GoString() string { return v.String() }

type localTrialPolicyReadPin struct {
	admission  LocalTrialConfigAdmission
	projection LocalTrialPolicyProjection
}

// LocalTrialPolicyReader verifies one admission. Its first read pins the exact
// evidence for comparison only. Every read must reacquire live authority.
type LocalTrialPolicyReader struct {
	id        string
	authority LocalTrialPolicyReadAuthority
	store     LocalTrialPolicyProjectionStore
	roots     map[string]*ecdsa.PublicKey
	first     atomic.Pointer[localTrialPolicyReadPin]
}

func (*LocalTrialPolicyReader) String() string     { return "LocalTrialPolicyReader([redacted])" }
func (v *LocalTrialPolicyReader) GoString() string { return v.String() }

// configRoots are POLICY's independently pinned public verification keys.
// They are never taken from the admission, a SQL row or the compact itself.
func NewLocalTrialPolicyReader(id string, authority LocalTrialPolicyReadAuthority, store LocalTrialPolicyProjectionStore, configRoots map[string]*ecdsa.PublicKey) (*LocalTrialPolicyReader, error) {
	if len(id) != 43 || !archiveAdmissionDigest(id) || authority == nil || store == nil {
		return nil, enrollment.ErrDenied
	}
	roots, err := localTrialOwnedRoots(configRoots)
	if err != nil {
		return nil, enrollment.ErrDenied
	}
	return &LocalTrialPolicyReader{id: id, authority: authority, store: store, roots: roots}, nil
}

func (r *LocalTrialPolicyReader) verify(a LocalTrialConfigAdmission, p LocalTrialPolicyProjection, now time.Time) (LocalTrialPolicySnapshot, error) {
	zero := LocalTrialPolicySnapshot{}
	if a.ID != r.id || p.AdmissionID != r.id || len(p.CandidateContentHash) != 64 || len(p.CiphertextHash) != 43 ||
		!archiveAdmissionDigest(p.CiphertextHash) || len(p.ArtifactHash) != 43 || !archiveAdmissionDigest(p.ArtifactHash) ||
		p.PreviewExpiresAtMs <= a.CreatedAtMs || p.PreviewExpiresAtMs > localtrial.MaxInteger ||
		p.ApprovalUntilMs != min(p.PreviewExpiresAtMs, a.TrialUntilMs) || p.AuthorityUntilMs > p.ApprovalUntilMs ||
		p.RetainedAtMs < a.CreatedAtMs || now.UnixMilli() < p.RetainedAtMs || now.UnixMilli() >= p.AuthorityUntilMs ||
		p.Retention.ID == p.Approval.ID || p.Approval.ID == p.Projection.ID || p.Retention.ID == p.Projection.ID {
		return zero, enrollment.ErrDenied
	}
	raw, err := localTrialRetentionScope(a)
	if err != nil || p.ScopeHash != identity.Hash(raw) ||
		!p.Retention.matches(a, "configuration.local-trial.retain", "retained", p.ScopeHash, p.CiphertextHash) ||
		!p.Approval.matches(a, "configuration.local-trial.approve", "approved", p.ArtifactHash, p.CompactHash) ||
		!p.Projection.matches(a, "configuration.local-trial.project", "projected", p.CompactHash, p.TrialHash) {
		return zero, enrollment.ErrDenied
	}
	s := LocalTrialPolicySnapshot{Admission: a, Trial: a.trial(p.CandidateContentHash), ArtifactHash: p.ArtifactHash,
		ApprovalUntilMs: p.ApprovalUntilMs, Approval: LocalTrialFirstCompact{p.Compact, p.CompactHash, p.Approval.BeforeHash, p.Approval.AfterHash, p.Approval.Count}}
	binding, err := s.binding(r.id, now)
	if err != nil {
		return zero, enrollment.ErrDenied
	}
	at := now.UnixMilli()
	claims, err := policy.VerifyLocalTrialApproval(s.Approval.Compact, s.Trial, binding, localtrial.Window{LowerMs: at, UpperMs: at}, r.roots)
	if err != nil || claims.TrialHash != p.TrialHash {
		return zero, enrollment.ErrDenied
	}
	return s, nil
}

func (r *LocalTrialPolicyReader) pin(value localTrialPolicyReadPin) bool {
	return r.first.CompareAndSwap(nil, &value) || *r.first.Load() == value
}

// ReadApproval is a verification step only. It does not read existing permits
// and deliberately cannot implement LocalTrialPolicyOwner.Current or CommitFirst.
func (r *LocalTrialPolicyReader) ReadApproval(ctx context.Context, now time.Time) (LocalTrialPolicySnapshot, error) {
	zero := LocalTrialPolicySnapshot{}
	if r == nil || r.authority == nil || r.store == nil || ctx == nil || ctx.Err() != nil ||
		now.UnixMilli() < 1 || now.UnixMilli() > localtrial.MaxInteger-240000 {
		return zero, enrollment.ErrDenied
	}
	step, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	started := time.Now()
	current := func() time.Time { return now.Add(time.Since(started)) }
	a, err := r.authority.CapturePolicyAdmission(step, r.id, current())
	if err != nil || step.Err() != nil || a.ID != r.id || current().UnixMilli() < a.CreatedAtMs || current().UnixMilli() >= a.TrialUntilMs {
		return zero, enrollment.ErrDenied
	}
	if _, err = localTrialRetentionScope(a); err != nil {
		return zero, enrollment.ErrDenied
	}
	tx, err := r.store.BeginPolicyRead(step)
	if err != nil || tx == nil {
		return zero, enrollment.ErrUnavailable
	}
	defer tx.Rollback()
	anchor := current()
	if r.authority.LockPolicyAdmission(step, tx, a, anchor) != nil || step.Err() != nil {
		return zero, enrollment.ErrDenied
	}
	p, err := r.store.LockPolicyProjection(step, tx, a, anchor)
	if err != nil || step.Err() != nil {
		return zero, enrollment.ErrUnavailable
	}
	if _, err = r.verify(a, p, current()); err != nil {
		return zero, enrollment.ErrDenied
	}
	if r.authority.LockPolicyAdmission(step, tx, a, anchor) != nil || step.Err() != nil || current().UnixMilli() >= p.AuthorityUntilMs {
		return zero, enrollment.ErrDenied
	}
	if tx.Commit() != nil || step.Err() != nil {
		return zero, enrollment.ErrUnavailable
	}
	verified, err := r.verify(a, p, current())
	if err != nil || step.Err() != nil || current().UnixMilli() >= p.AuthorityUntilMs || !r.pin(localTrialPolicyReadPin{a, p}) {
		return zero, enrollment.ErrDenied
	}
	return verified, nil
}
