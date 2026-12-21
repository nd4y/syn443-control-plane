package supportchat

import (
	"context"
	"database/sql"
	"math"
	"time"
)

// UploadLimits controls new upload reservations. Published files only count
// against the sender's total. A changed lifetime never rewrites existing rows.
type UploadLimits struct {
	PendingCount  int64 `json:"pendingCount"`
	PendingBytes  int64 `json:"pendingBytes"`
	TotalBytes    int64 `json:"totalBytes"`
	SharedCount   int64 `json:"sharedCount"`
	SharedBytes   int64 `json:"sharedBytes"`
	LifetimeHours int64 `json:"lifetimeHours"`
}

func (l UploadLimits) Validate() error {
	if l.PendingCount < 1 || l.PendingCount > 64 ||
		l.PendingBytes < 1 || l.TotalBytes < l.PendingBytes || l.TotalBytes > 1<<40 ||
		l.SharedCount < 1 || l.SharedCount > 65536 || l.SharedBytes < 1 || l.SharedBytes > 1<<40 ||
		l.LifetimeHours < 1 || l.LifetimeHours > 168 {
		return ErrInvalid
	}
	return nil
}

const fetchLimits = `SELECT revision,pending_count,pending_bytes,total_bytes,shared_count,shared_bytes,lifetime_hours
 FROM chat_upload_limits WHERE singleton`

func scanLimits(row *sql.Row) (UploadLimits, int64, error) {
	var limits UploadLimits
	var revision int64
	if err := row.Scan(&revision, &limits.PendingCount, &limits.PendingBytes, &limits.TotalBytes,
		&limits.SharedCount, &limits.SharedBytes, &limits.LifetimeHours); err != nil {
		return UploadLimits{}, 0, err
	}
	if revision < 1 || limits.Validate() != nil {
		return UploadLimits{}, 0, ErrInvalid
	}
	return limits, revision, nil
}

func CurrentUploadLimits(ctx context.Context, db *sql.DB) (UploadLimits, int64, error) {
	return scanLimits(db.QueryRowContext(ctx, fetchLimits))
}

// ConfigureUploadLimits is only available to the migration owner. The audit
// and compare-and-swap share a transaction. Never record a message or file.
func ConfigureUploadLimits(ctx context.Context, db *sql.DB, expected int64, l UploadLimits) (int64, error) {
	if expected < 1 || expected == math.MaxInt64 || l.Validate() != nil {
		return 0, ErrInvalid
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	old, rev, err := scanLimits(tx.QueryRowContext(ctx, fetchLimits+" FOR UPDATE"))
	if err != nil {
		return 0, err
	}
	if rev != expected {
		return 0, ErrConflict
	}
	if old == l {
		return rev, tx.Commit()
	}
	// Capture the six permitted fields explicitly. Future metadata on the
	// configuration table must never flow into the audit by accident.
	var next int64
	err = tx.QueryRowContext(ctx, `WITH prior AS MATERIALIZED (
      SELECT pending_count,pending_bytes,total_bytes,shared_count,shared_bytes,lifetime_hours
      FROM chat_upload_limits WHERE singleton AND revision=$1
    ), changed AS (
      UPDATE chat_upload_limits SET revision=revision+1,pending_count=$2,pending_bytes=$3,
       total_bytes=$4,shared_count=$5,shared_bytes=$6,lifetime_hours=$7
      WHERE singleton AND revision=$1
      RETURNING pending_count,pending_bytes,total_bytes,shared_count,shared_bytes,lifetime_hours
    )
    INSERT INTO chat_upload_limits_audit(revision,previous_limits,new_limits)
      SELECT $1::bigint+1,to_jsonb(prior),to_jsonb(changed) FROM prior CROSS JOIN changed
      RETURNING revision`, rev, l.PendingCount, l.PendingBytes, l.TotalBytes, l.SharedCount, l.SharedBytes, l.LifetimeHours).Scan(&next)
	if err != nil {
		return 0, err
	}
	if next != expected+1 {
		return 0, ErrConflict
	}
	if err = tx.Commit(); err != nil {
		return 0, err
	}
	return next, nil
}

// reserveCapacity runs after replay detection and sender-local cleanup. All
// writers lock the same row until the upload INSERT commits or rolls back.
// Use a separate statement after that lock to observe a preceding writer's
// commit. Stronger isolation would reuse a stale snapshot and is refused.
func reserveCapacity(ctx context.Context, tx *sql.Tx, sender string, size int64) (time.Duration, error) {
	l, _, err := scanLimits(tx.QueryRowContext(ctx, fetchLimits+" FOR UPDATE"))
	if err != nil {
		return 0, err
	}
	var count, pending, total, sharedCount, sharedBytes int64
	var fresh bool
	err = tx.QueryRowContext(ctx, `SELECT current_setting('transaction_isolation')='read committed',
        count(*) FILTER(WHERE message_id IS NULL),
        COALESCE(sum(size) FILTER(WHERE message_id IS NULL),0),COALESCE(sum(size),0),
        (SELECT count(*) FROM chat_uploads WHERE message_id IS NULL),
        (SELECT COALESCE(sum(size),0) FROM chat_uploads WHERE message_id IS NULL)
        FROM chat_uploads WHERE sender=$1`, sender).Scan(&fresh, &count, &pending, &total, &sharedCount, &sharedBytes)
	if err != nil {
		return 0, err
	}
	if !fresh {
		return 0, ErrDenied
	}
	if count >= l.PendingCount || size > l.PendingBytes-pending || size > l.TotalBytes-total ||
		sharedCount >= l.SharedCount || size > l.SharedBytes-sharedBytes {
		return 0, ErrQuota
	}
	return time.Duration(l.LifetimeHours) * time.Hour, nil
}
