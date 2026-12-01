package supportarchive

import (
	"context"
	"database/sql"
	_ "embed"
	"errors"
	"time"
)

const (
	MaxArchiveRetention  = 30 * 24 * time.Hour
	MaxArchivePurgeBatch = 64
)

var (
	ErrStorageDenied      = errors.New("support_archive_storage_denied")
	ErrStorageUnavailable = errors.New("support_archive_storage_unavailable")
)

// OwnerStorageSchema is an explicit optional owner migration. The process
// that imports this package does not install it or obtain upload authority.
//
//go:embed owner_storage.sql
var OwnerStorageSchema string

// PurgeExpired deletes a bounded batch at an explicit trusted cutoff. The
// owner must own both archive tables and the audit table. Purge returns only
// the number of rows committed; audit and ciphertext deletion are atomic.
func PurgeExpired(ctx context.Context, db *sql.DB, now time.Time, batch int) (int, error) {
	if now.Before(time.UnixMilli(1)) || now.After(time.UnixMilli(maxWireInt)) ||
		!now.Equal(time.UnixMilli(now.UnixMilli())) || batch < 1 || batch > MaxArchivePurgeBatch {
		return 0, ErrInvalid
	}
	if ctx == nil || ctx.Err() != nil || db == nil {
		return 0, ErrStorageDenied
	}
	step, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tx, err := db.BeginTx(step, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return 0, ErrStorageUnavailable
	}
	defer tx.Rollback()
	var owner bool
	if err := tx.QueryRowContext(step, `SELECT EXISTS(
	 SELECT 1 FROM pg_catalog.pg_database d WHERE d.datname=current_database()
	  AND current_user=pg_get_userbyid(d.datdba) AND session_user=pg_get_userbyid(d.datdba))
	 AND (SELECT count(*)=3 AND bool_and(current_user=pg_get_userbyid(c.relowner)) FROM pg_catalog.pg_class c
	  WHERE c.oid IN (to_regclass('public.managed_support_archive_receipts'),
	   to_regclass('public.managed_support_archive_ciphertexts'),to_regclass('public.catalog_audit')))`).Scan(&owner); err != nil || !owner {
		return 0, ErrStorageDenied
	}
	at := now.UnixMilli()
	// A single bounded statement locks metadata, cascades its ciphertext
	// and writes one audit per deleted receipt under the same transaction.
	var purged int
	err = tx.QueryRowContext(step, `WITH selected AS (
	 SELECT r.archive_id FROM public.managed_support_archive_receipts r
	 WHERE r.expires_at_ms<=$1::bigint ORDER BY r.expires_at_ms,r.archive_id LIMIT $2 FOR UPDATE OF r SKIP LOCKED
	), removed AS (
	 DELETE FROM public.managed_support_archive_receipts r USING selected
	 WHERE r.archive_id=selected.archive_id AND r.expires_at_ms<=$1
	 RETURNING r.archive_id,r.command_id,r.ciphertext_sha256
	), audited AS (
	 INSERT INTO public.catalog_audit(actor,action,target,request_id,observed_at,before_hash,after_hash,outcome)
	 SELECT '','support.archive.purge',archive_id,command_id,$1/1000,ciphertext_sha256,'','allowed' FROM removed
	 RETURNING actor,action,target,request_id,observed_at,before_hash,after_hash,outcome
	)
	SELECT CASE WHEN (SELECT count(*) FROM selected)=(SELECT count(*) FROM removed)
	 AND (SELECT count(*) FROM removed)=count(*)
	 AND NOT EXISTS(SELECT 1 FROM removed r LEFT JOIN audited a
	  ON a.request_id=r.command_id AND a.target=r.archive_id AND a.before_hash=r.ciphertext_sha256
	   AND a.after_hash='' AND a.actor='' AND a.action='support.archive.purge' AND a.outcome='allowed' AND a.observed_at=$1/1000
	  WHERE a.request_id IS NULL)
	 THEN count(*) ELSE -1 END FROM audited`, at, batch).Scan(&purged)
	if err != nil || purged < 0 || purged > batch || step.Err() != nil {
		return 0, ErrStorageUnavailable
	}
	if tx.Commit() != nil {
		return 0, ErrStorageUnavailable
	}
	return purged, nil
}
