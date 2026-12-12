package deviceprovisioning

import (
	"context"
	"database/sql"
	"sync/atomic"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
)

// No compiler, source reader, opener, signing key or candidate is returned to
// POLICY. The private receiver exports only capture and lock method values.
type localTrialSourceOwner struct {
	auth     *authenticatedTrialAuthority
	compiler *ConfigurationPublisher
	first    atomic.Pointer[localTrialSourcePin]
}

type localTrialSourceDigests struct{ candidate, artifact string }

type localTrialSourcePin struct {
	admission LocalTrialConfigAdmission
	digests   localTrialSourceDigests
	lock      func(context.Context, *sql.Tx, time.Time) error
	now       func() time.Time
	until     int64
}

func (o *localTrialSourceOwner) capture(ctx context.Context, id string, at time.Time) (authenticatedTrialSnapshot, error) {
	var zero authenticatedTrialSnapshot
	start := time.Now()
	current := func() time.Time { return at.Add(time.Since(start)) }
	proof, err := o.auth.reauthenticateTrialForPolicy(ctx, id, at)
	if err != nil || ctx.Err() != nil || ConfigurationRuntimeRole(ctx, o.compiler.Store.DB, true) != nil {
		return zero, enrollment.ErrDenied
	}
	// Repeat CONFIG's exact preview checks and compilation for every read,
	// including the post-commit readback and a retry with a retained permit.
	prepared, err := o.compiler.prepareLocalTrial(ctx, proof.admission, current)
	if err != nil {
		return zero, enrollment.ErrDenied
	}
	defer clear(prepared.plain)
	// Only this private compilation is reduced to fences. The source map
	// with decoded outbounds is not needed to revalidate a selection.
	for _, fence := range prepared.compiled.fences {
		fence.sources = fence.sources.TrialLockOnly()
	}
	pin := &localTrialSourcePin{
		admission: proof.admission,
		digests:   localTrialSourceDigests{prepared.trial.CandidateContentHash, identity.Hash(prepared.plain)},
		lock:      prepared.compiled.lock, now: current,
		until: min(prepared.compiled.until, prepared.expires, prepared.trial.TrialUntilMs),
	}
	if ctx.Err() != nil || current().UnixMilli() >= pin.until {
		return zero, enrollment.ErrDenied
	}
	// The first locks describe the original dependencies, never a replacement
	// chosen by a later capture between verification and commit.
	if !o.first.CompareAndSwap(nil, pin) {
		first := o.first.Load()
		if first.admission != pin.admission || first.digests != pin.digests || first.until != pin.until ||
			first.now().UnixMilli() >= first.until {
			return zero, enrollment.ErrDenied
		}
	}
	return proof, nil
}

// Acquire the same account, layer ACL, assignment and selected-source locks as
// CONFIG before the admission locks. All checks use the caller's transaction.
// Do not call the compiler or external services while any SQL lock is held.
func (o *localTrialSourceOwner) lock(ctx context.Context, tx *sql.Tx, a LocalTrialConfigAdmission, anchor time.Time) (localTrialSourceDigests, error) {
	pin := o.first.Load()
	if pin == nil || pin.admission != a || ctx.Err() != nil || tx == nil {
		return localTrialSourceDigests{}, enrollment.ErrDenied
	}
	now := pin.now()
	if anchor.After(now) {
		now = anchor
	}
	if now.UnixMilli() >= pin.until || pin.lock(ctx, tx, now) != nil || ctx.Err() != nil ||
		pin.now().UnixMilli() >= pin.until {
		return localTrialSourceDigests{}, enrollment.ErrDenied
	}
	return pin.digests, nil
}

// Compare against the retained, audited approval in this very transaction.
// No new SQL grant, ciphertext reader or signing operation is required.
func (d localTrialSourceDigests) matchesProjection(ctx context.Context, tx *sql.Tx, a LocalTrialConfigAdmission, anchor time.Time) bool {
	scope, at, err := localTrialRetentionInput(ctx, tx, a, anchor)
	if err != nil {
		return false
	}
	defer clear(scope)
	var retained localTrialSourceDigests
	err = tx.QueryRowContext(ctx, `SELECT candidate_hash,artifact_hash FROM public.managed_local_trial_policy_projection($1,$2)`, scope, at).
		Scan(&retained.candidate, &retained.artifact)
	return err == nil && ctx.Err() == nil && retained == d
}
