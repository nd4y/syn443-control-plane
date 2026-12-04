package deviceprovisioning

import (
	"context"
	"database/sql"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
)

// The owner verifies the exact admission baseline using the separate Enrollment
// verifier before opening this transaction. This fence compares the resulting
// ciphertext fingerprint and immutable clock with the currently locked holder.
// It performs no external I/O and uses the caller's original after-BEGIN anchor.
func lockLocalTrialBaselineSnapshot(ctx context.Context, tx *sql.Tx, expected localTrialAdmissionMetadata, plan localTrialClockPlan,
	verified enrollment.LocalTrialBaselineResult, anchor time.Time) error {
	if ctx == nil || ctx.Err() != nil || tx == nil || !expected.valid(expected.admission, expected.epoch, anchor) ||
		!archiveAdmissionDigest(verified.PublicationCiphertextHash) || anchor.UnixMilli() >= plan.trialUntil ||
		verified.UntilMs <= plan.restoreUntil || verified.UntilMs > min(plan.accountUntil, plan.offlineUntil) {
		return enrollment.ErrDenied
	}
	snapshot := localTrialClockSnapshot(expected)
	matches := plan.snapshotHash == identity.Hash(snapshot)
	clear(snapshot)
	if !matches {
		return enrollment.ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	current, err := lockLocalTrialAdmissionMetadata(ctx, tx, expected.admission, expected.epoch, anchor)
	if err != nil || current != expected {
		return enrollment.ErrDenied
	}

	// The metadata fence already holds SHARE locks on the device and account.
	// Compare only the digest inside SQL. The publisher needs no new SQL grant.
	var same bool
	err = tx.QueryRowContext(ctx, `SELECT
 CASE WHEN octet_length(d.publication) BETWEEN 29 AND $2
 THEN translate(encode(sha256(d.publication),'base64'),'+/=','-_')=$3 ELSE false END
 AND least(a.valid_until,9007199254740)*1000 >= $4 AND d.offline_until = $5
 AND $6 + greatest(0,floor(extract(epoch FROM clock_timestamp()-transaction_timestamp())*1000))::bigint < $7
 FROM identity_devices d JOIN identity_accounts a ON a.owner=d.owner
 WHERE d.id=$1`, expected.device, enrollment.MaxRouteDiagnosticPublicationCiphertext,
		verified.PublicationCiphertextHash, verified.UntilMs, expected.baselineOffline/1000, anchor.UnixMilli(), plan.trialUntil).Scan(&same)
	if err != nil || !same || ctx.Err() != nil {
		return enrollment.ErrDenied
	}
	return nil
}
