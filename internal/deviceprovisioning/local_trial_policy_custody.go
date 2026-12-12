package deviceprovisioning

import (
	"context"
	"crypto/ecdsa"
	"database/sql"
	"sync/atomic"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/localtrial"
	"github.com/nd4y/syn443-control-plane/internal/policy"
)

// LocalTrialPolicyPermitStore extends the reader's restricted transaction.
// BeginPolicyRead on this capability must also allow first-record custody.
// LockPolicyPermit must serialize first issuance per admission, check the
// actual restricted caller, issuer and exact audit count, and distinguish
// genuine absence (zero, nil) from a damaged, hidden or partial record.
// PutFirstPolicyPermit inserts one permit and its audit in that transaction
// or leaves an existing first record unchanged. It must never commit itself.
type LocalTrialPolicyPermitStore interface {
	LocalTrialPolicyProjectionStore
	LockPolicyPermit(context.Context, *sql.Tx, LocalTrialConfigAdmission, LocalTrialPolicyProjection, time.Time) (LocalTrialPolicyPermitRecord, error)
	PutFirstPolicyPermit(context.Context, *sql.Tx, LocalTrialConfigAdmission, LocalTrialPolicyProjection, LocalTrialFirstCompact, time.Time) error
}

type LocalTrialPolicyPermitRecord struct {
	First LocalTrialFirstCompact `json:"-"`
	Audit LocalTrialPolicyAudit  `json:"-"`
}

func (LocalTrialPolicyPermitRecord) String() string {
	return "LocalTrialPolicyPermitRecord([redacted])"
}
func (v LocalTrialPolicyPermitRecord) GoString() string { return v.String() }

// LocalTrialPolicyCustody has public verification keys only. Pins detect a
// disappearing or replaced record, but never substitute for reauthorization.
type LocalTrialPolicyCustody struct {
	reader   *LocalTrialPolicyReader
	store    LocalTrialPolicyPermitStore
	roots    map[string]*ecdsa.PublicKey
	observed atomic.Pointer[LocalTrialPolicySnapshot]
	first    atomic.Pointer[LocalTrialPolicyPermitRecord]
}

var _ LocalTrialPolicyOwner = (*LocalTrialPolicyCustody)(nil)

func (*LocalTrialPolicyCustody) String() string     { return "LocalTrialPolicyCustody([redacted])" }
func (v *LocalTrialPolicyCustody) GoString() string { return v.String() }

func NewLocalTrialPolicyCustody(reader *LocalTrialPolicyReader, policyRoots map[string]*ecdsa.PublicKey) (*LocalTrialPolicyCustody, error) {
	if reader == nil || reader.authority == nil || len(reader.roots) == 0 || !archiveAdmissionDigest(reader.id) || len(reader.id) != 43 {
		return nil, enrollment.ErrDenied
	}
	store, ok := reader.store.(LocalTrialPolicyPermitStore)
	roots, err := localTrialOwnedRoots(policyRoots)
	if !ok || err != nil {
		return nil, enrollment.ErrDenied
	}
	for id, key := range roots {
		if reader.roots[id] != nil {
			return nil, enrollment.ErrDenied
		}
		for _, config := range reader.roots {
			if key.Equal(config) {
				return nil, enrollment.ErrDenied
			}
		}
	}
	return &LocalTrialPolicyCustody{reader: reader, store: store, roots: roots}, nil
}

func (c *LocalTrialPolicyCustody) verifyFirst(s LocalTrialPolicySnapshot, first LocalTrialFirstCompact, now time.Time) error {
	if !first.valid(s.Approval.Hash) {
		return enrollment.ErrDenied
	}
	b, err := s.binding(c.reader.id, now)
	if err != nil {
		return enrollment.ErrDenied
	}
	at := now.UnixMilli()
	v, err := policy.VerifyLocalTrialIssuance(first.Compact, s.Approval.Compact, s.Trial, b,
		localtrial.Window{LowerMs: at, UpperMs: at}, c.reader.roots, c.roots)
	if err != nil || v.PermitHash != first.Hash || v.ApprovalHash != s.Approval.Hash {
		return enrollment.ErrDenied
	}
	return nil
}

func (c *LocalTrialPolicyCustody) verifyPermit(s LocalTrialPolicySnapshot, p LocalTrialPolicyProjection, rec LocalTrialPolicyPermitRecord, now time.Time) error {
	if c == nil || c.reader == nil {
		return enrollment.ErrDenied
	}
	verified, err := c.reader.verify(s.Admission, p, now)
	a := rec.Audit
	if err != nil || !sameLocalTrialPolicy(verified, s) ||
		(s.Permit != (LocalTrialFirstCompact{}) && s.Permit != rec.First) ||
		!a.matches(s.Admission, "configuration.local-trial.issue", "issued", p.CompactHash, rec.First.Hash) ||
		a.ID == p.Retention.ID || a.ID == p.Approval.ID || a.ID == p.Projection.ID {
		return enrollment.ErrDenied
	}
	return c.verifyFirst(verified, rec.First, now)
}

func (c *LocalTrialPolicyCustody) Current(ctx context.Context, id string, now time.Time) (LocalTrialPolicySnapshot, error) {
	return c.transact(ctx, id, now, nil, LocalTrialFirstCompact{})
}

func (c *LocalTrialPolicyCustody) CommitFirst(ctx context.Context, expected LocalTrialPolicySnapshot, first LocalTrialFirstCompact, now time.Time) (LocalTrialFirstCompact, error) {
	if c == nil || expected.Permit != (LocalTrialFirstCompact{}) || !first.valid(expected.Approval.Hash) {
		return LocalTrialFirstCompact{}, enrollment.ErrDenied
	}
	seen := c.observed.Load()
	if seen == nil || *seen != expected {
		return LocalTrialFirstCompact{}, enrollment.ErrDenied
	}
	result, err := c.transact(ctx, expected.Admission.ID, now, &expected, first)
	return result.Permit, err
}

// Every attempt reopens proof before acquiring SQL locks. A commit accepts
// only a previously observed empty slot. A concurrent winner is verified and
// returned unchanged. No record is released after an uncertain commit.
func (c *LocalTrialPolicyCustody) transact(ctx context.Context, id string, now time.Time, expected *LocalTrialPolicySnapshot, proposal LocalTrialFirstCompact) (LocalTrialPolicySnapshot, error) {
	zero := LocalTrialPolicySnapshot{}
	if c == nil || c.reader == nil || c.store == nil || ctx == nil || ctx.Err() != nil || id != c.reader.id ||
		now.UnixMilli() < 1 || now.UnixMilli() > localtrial.MaxInteger-240000 {
		return zero, enrollment.ErrDenied
	}
	step, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	start := time.Now()
	current := func() time.Time { return now.Add(time.Since(start)) }
	r := c.reader
	a, err := r.authority.CapturePolicyAdmission(step, id, current())
	if err != nil || step.Err() != nil || a.ID != id || current().UnixMilli() < a.CreatedAtMs || current().UnixMilli() >= a.TrialUntilMs {
		return zero, enrollment.ErrDenied
	}
	if _, err = localTrialRetentionScope(a); err != nil {
		return zero, enrollment.ErrDenied
	}
	tx, err := c.store.BeginPolicyRead(step)
	if err != nil || tx == nil {
		return zero, enrollment.ErrUnavailable
	}
	defer tx.Rollback()
	anchor := current()
	if r.authority.LockPolicyAdmission(step, tx, a, anchor) != nil || step.Err() != nil {
		return zero, enrollment.ErrDenied
	}
	p, err := c.store.LockPolicyProjection(step, tx, a, anchor)
	if err != nil || step.Err() != nil {
		return zero, enrollment.ErrUnavailable
	}
	proof := localTrialPolicyReadPin{a, p}
	s, err := r.verify(a, p, current())
	if err != nil || (expected != nil && (*expected != s || c.verifyFirst(s, proposal, current()) != nil)) {
		return zero, enrollment.ErrDenied
	}
	if pinned := r.first.Load(); pinned != nil && *pinned != proof {
		return zero, enrollment.ErrDenied
	}
	rec, err := c.store.LockPolicyPermit(step, tx, a, p, anchor)
	if err != nil || step.Err() != nil {
		return zero, enrollment.ErrUnavailable
	}
	empty := LocalTrialPolicyPermitRecord{}
	if pinned := c.first.Load(); pinned != nil && *pinned != rec {
		return zero, enrollment.ErrDenied
	}
	if expected != nil && rec == empty {
		if current().UnixMilli() >= p.AuthorityUntilMs || c.verifyFirst(s, proposal, current()) != nil || step.Err() != nil {
			return zero, enrollment.ErrDenied
		}
		if c.store.PutFirstPolicyPermit(step, tx, a, p, proposal, anchor) != nil || step.Err() != nil {
			return zero, enrollment.ErrUnavailable
		}
		rec, err = c.store.LockPolicyPermit(step, tx, a, p, anchor)
		if err != nil || rec.First != proposal || step.Err() != nil {
			return zero, enrollment.ErrUnavailable
		}
	}
	if rec != empty && c.verifyPermit(s, p, rec, current()) != nil {
		return zero, enrollment.ErrDenied
	}
	if r.authority.LockPolicyAdmission(step, tx, a, anchor) != nil || step.Err() != nil || current().UnixMilli() >= p.AuthorityUntilMs {
		return zero, enrollment.ErrDenied
	}
	if tx.Commit() != nil || step.Err() != nil {
		return zero, enrollment.ErrUnavailable
	}
	if after, e := r.verify(a, p, current()); e != nil || after != s ||
		(rec != empty && c.verifyPermit(s, p, rec, current()) != nil) || step.Err() != nil || current().UnixMilli() >= p.AuthorityUntilMs || !r.pin(proof) {
		return zero, enrollment.ErrUnavailable
	}
	if rec != empty {
		if !c.first.CompareAndSwap(nil, &rec) && *c.first.Load() != rec {
			return zero, enrollment.ErrUnavailable
		}
		s.Permit = rec.First
	} else if c.first.Load() != nil || (!c.observed.CompareAndSwap(nil, &s) && *c.observed.Load() != s) {
		return zero, enrollment.ErrUnavailable
	}
	return s, nil
}
