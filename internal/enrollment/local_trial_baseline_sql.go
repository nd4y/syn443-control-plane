package enrollment

import (
	"context"
	"crypto/ecdsa"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/localtrial"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusauthority"
)

// Reuses the existing exact-holder read/open capabilities and their restricted
// role preflight. It adds no SQL function, grant, query, key or listener.
type StoredLocalTrialBaselineVerifier struct {
	owner    *StoredRouteDiagnosticActivationVerifier
	verifier *LocalTrialBaselineVerifier
}

func (*StoredLocalTrialBaselineVerifier) String() string {
	return "StoredLocalTrialBaselineVerifier([redacted])"
}
func (v *StoredLocalTrialBaselineVerifier) GoString() string { return v.String() }

func NewStoredLocalTrialBaselineVerifier(ctx context.Context, store *Store, head supportstatusauthority.EpochHead, clock RouteDiagnosticActivationClock,
	roots map[string]*ecdsa.PublicKey) (*StoredLocalTrialBaselineVerifier, error) {
	owner, err := NewStoredRouteDiagnosticActivationVerifier(ctx, store, head, clock, roots)
	if err != nil {
		return nil, err
	}
	verifier, err := NewLocalTrialBaselineVerifier(owner.read, owner.open, roots)
	if err != nil {
		return nil, err
	}
	return &StoredLocalTrialBaselineVerifier{owner: owner, verifier: verifier}, nil
}

// at is the trusted channel sample. The Enrollment owner supplies a newer own
// sample and fresh external epoch after crypto. No shared Store.Now is called.
// This fresh MVCC snapshot is not final CONFIG LockExact or admin authority.
func (v *StoredLocalTrialBaselineVerifier) VerifyLocalTrialBaseline(ctx context.Context, e LocalTrialBaselineEvidence, at time.Time) (LocalTrialBaselineResult, error) {
	zero := LocalTrialBaselineResult{}
	if v == nil || v.owner == nil || v.verifier == nil || ctx == nil || !localTrialBaselineInput(e, at) {
		return zero, ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	started := time.Now()
	now, err := v.owner.now(ctx)
	if err != nil || now.Before(at) {
		return zero, ErrUnavailable
	}
	result, err := v.verifier.VerifyLocalTrialBaseline(ctx, e, now)
	if err != nil {
		return zero, err
	}
	settled, err := v.owner.now(ctx)
	if err != nil || settled.Before(now) || !localTrialBaselineInput(e, settled) || result.UntilMs <= e.RestoreUntilMs {
		return zero, ErrUnavailable
	}
	epoch, err := v.owner.epoch(ctx)
	if err != nil || epoch != e.SecurityEpoch || !localTrialBaselineInput(e, now.Add(time.Since(started))) || ctx.Err() != nil ||
		result.UntilMs > localtrial.MaxInteger || result.UntilMs <= settled.UnixMilli() {
		return zero, ErrUnavailable
	}
	return result, nil
}
