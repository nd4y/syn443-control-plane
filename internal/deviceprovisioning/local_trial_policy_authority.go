package deviceprovisioning

import (
	"context"
	"database/sql"
	"sync/atomic"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/catalog"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/localtrial"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusauthority"
)

// Only this read capability crosses the owner boundary. In particular a POLICY
// transaction cannot use CONFIG's clock-creating fence, opener or signing key.
type authenticatedTrialPolicyAuthority struct {
	id          string
	clock       localTrialClockPolicy
	head        supportstatusauthority.EpochHead
	capture     func(context.Context, string, time.Time) (authenticatedTrialSnapshot, error)
	lockSources func(context.Context, *sql.Tx, LocalTrialConfigAdmission, time.Time) (localTrialSourceDigests, error)
	first       atomic.Pointer[authenticatedTrialSnapshot]
}

var _ LocalTrialPolicyReadAuthority = (*authenticatedTrialPolicyAuthority)(nil)

func (*authenticatedTrialPolicyAuthority) String() string {
	return "LocalTrialPolicyAuthority([redacted])"
}
func (s *authenticatedTrialPolicyAuthority) GoString() string { return s.String() }

// NewAuthenticatedLocalTrialPolicyAuthority is called on the authentication
// owner's side. Require the concrete authenticated source together with
// CONFIG's private catalog reader. This is an in-process
// capability boundary, not a separate database login or a network transport.
func NewAuthenticatedLocalTrialPolicyAuthority(source LocalTrialConfigAuthority, sources *catalog.Store) (LocalTrialPolicyReadAuthority, error) {
	owner, ok := source.(*authenticatedTrialAuthority)
	if !ok || owner == nil || owner.store == nil || !sources.TrialSourceReady(owner.store.DB) ||
		owner.head == nil || owner.verifier == nil || owner.baseline == nil ||
		len(owner.scope.AdmissionID) != 43 || !archiveAdmissionDigest(owner.scope.AdmissionID) {
		return nil, enrollment.ErrDenied
	}
	// Keep the validated reader bound to the same SQL pool even if the
	// owner later replaces its own store handle.
	reader := *sources
	checks := &localTrialSourceOwner{auth: owner, compiler: &ConfigurationPublisher{
		Store: owner.store, Sources: &reader, Origin: owner.origin, Roots: owner.roots,
	}}
	return &authenticatedTrialPolicyAuthority{id: owner.scope.AdmissionID, clock: owner.clock, head: owner.head,
		capture: checks.capture, lockSources: checks.lock}, nil
}

// A previous pin can only constrain a fresh result. Even a cold retry of a
// retained permit must reopen the original receipt, verify MFA/DPoP and the
// scoped preview, and recheck the signed, acknowledged baseline over mTLS.
func (s *authenticatedTrialAuthority) reauthenticateTrialForPolicy(ctx context.Context, id string, at time.Time) (authenticatedTrialSnapshot, error) {
	a, err := s.Capture(ctx, id, at)
	if err != nil {
		return authenticatedTrialSnapshot{}, err
	}
	pinned := s.first.Load()
	if pinned == nil || pinned.admission != a {
		return authenticatedTrialSnapshot{}, enrollment.ErrDenied
	}
	return *pinned, nil
}

func (s *authenticatedTrialPolicyAuthority) CapturePolicyAdmission(ctx context.Context, id string, at time.Time) (LocalTrialConfigAdmission, error) {
	var zero LocalTrialConfigAdmission
	if s == nil || s.capture == nil || s.head == nil || ctx == nil || ctx.Err() != nil || id != s.id ||
		at.UnixMilli() < 1 || at.UnixMilli() > localtrial.MaxInteger-240000 {
		return zero, enrollment.ErrDenied
	}
	step, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	start := time.Now()
	proof, err := s.capture(step, id, at)
	if err != nil || step.Err() != nil {
		return zero, enrollment.ErrDenied
	}
	epoch, err := localtrial.AdmissionEpoch(step, s.head)
	current := at.Add(time.Since(start))
	a := proof.admission
	if err != nil || step.Err() != nil || a.ID != id || proof.metadata.admission != id || proof.metadata.epoch != epoch ||
		proof.plan.created != a.CreatedAtMs || proof.plan.trialUntil != a.TrialUntilMs || proof.plan.restoreUntil != a.RestoreUntilMs ||
		proof.verified.UntilMs != a.Binding.BaselineAuthorityUntilMs || proof.verified.UntilMs <= a.RestoreUntilMs ||
		!archiveAdmissionDigest(proof.verified.PublicationCiphertextHash) ||
		!validLocalTrialPolicyClock(proof.metadata, s.clock, proof.plan, current) {
		return zero, enrollment.ErrDenied
	}
	if !s.first.CompareAndSwap(nil, &proof) && *s.first.Load() != proof {
		return zero, enrollment.ErrDenied
	}
	return a, nil
}

// Called before reading custody and again before commit with the same anchor.
// The clock must already exist. A newly captured, correctly authenticated
// request alone is insufficient to fill a missing first record.
func (s *authenticatedTrialPolicyAuthority) LockPolicyAdmission(ctx context.Context, tx *sql.Tx, a LocalTrialConfigAdmission, anchor time.Time) error {
	if s == nil || ctx == nil || ctx.Err() != nil || tx == nil {
		return enrollment.ErrDenied
	}
	proof := s.first.Load()
	if proof == nil || proof.admission != a || s.lockSources == nil {
		return enrollment.ErrDenied
	}
	step, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	epoch, err := localtrial.AdmissionEpoch(step, s.head)
	if err != nil || epoch != proof.metadata.epoch {
		return enrollment.ErrDenied
	}
	digests, err := s.lockSources(step, tx, a, anchor)
	if err != nil {
		return enrollment.ErrDenied
	}
	if err = lockLocalTrialPolicyClockPlan(step, tx, proof.metadata, s.clock, proof.plan, anchor); err != nil {
		return err
	}
	if err = lockLocalTrialBaselineSnapshot(step, tx, proof.metadata, proof.plan, proof.verified, anchor); err != nil {
		return err
	}
	if err = lockLocalTrialInstalledBootstrap(step, tx, a, anchor); err != nil {
		return err
	}
	if !digests.matchesProjection(step, tx, a, anchor) {
		return enrollment.ErrDenied
	}
	after, err := localtrial.AdmissionEpoch(step, s.head)
	if err != nil || after != epoch || step.Err() != nil {
		return enrollment.ErrDenied
	}
	return nil
}
