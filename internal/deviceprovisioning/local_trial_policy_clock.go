package deviceprovisioning

import (
	"context"
	"database/sql"
	_ "embed"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/localtrial"
)

//go:embed local_trial_policy_clock.sql
var localTrialPolicyClockSchema string

// LocalTrialPolicyClockOwnerDefinitions is an explicit upgrade after the
// admission owner has installed the original CONFIG clock. No startup caller.
func LocalTrialPolicyClockOwnerDefinitions() []string { return []string{localTrialPolicyClockSchema} }

// The expected plan comes from independently authenticated metadata and an
// explicit clock policy. Do not recalculate a deadline from the current time.
func validLocalTrialPolicyClock(m localTrialAdmissionMetadata, policy localTrialClockPolicy, expected localTrialClockPlan, anchor time.Time) bool {
	if !m.valid(m.admission, m.epoch, anchor) || m.requestedAt > localtrial.MaxInteger-localtrial.MaxTrialMs-localtrial.MaxReserveMs {
		return false
	}
	raw, err := policy.bytes()
	clear(raw)
	if err != nil {
		return false
	}
	snapshot := localTrialClockSnapshot(m)
	defer clear(snapshot)
	return expected.matches(m, policy, snapshot, anchor)
}

// Same-transaction read fence for POLICY. The caller authenticates the
// original proof, pins the epoch and verifies the signed Enrollment baseline
// independently. Keep the same trusted after-BEGIN anchor for every call.
// Missing clocks are denied, never created, even on a cold retry.
func lockLocalTrialPolicyClockPlan(ctx context.Context, tx *sql.Tx, m localTrialAdmissionMetadata, policy localTrialClockPolicy, expected localTrialClockPlan, anchor time.Time) error {
	if ctx == nil || ctx.Err() != nil || tx == nil || !validLocalTrialPolicyClock(m, policy, expected, anchor) {
		return enrollment.ErrDenied
	}
	step, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var verified bool
	err := tx.QueryRowContext(step, `SELECT public.managed_local_trial_policy_clock($1,$2,$3,$4,$5,$6)`,
		m.admission, m.epoch, anchor.UnixMilli(), expected.snapshotHash, expected.policyHash, expected.accountUntil).Scan(&verified)
	if err != nil || !verified || step.Err() != nil {
		return enrollment.ErrDenied
	}
	return nil
}
