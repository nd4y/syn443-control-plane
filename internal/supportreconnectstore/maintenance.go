package supportreconnectstore

import (
	"context"
	"database/sql"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
)

const (
	// Retention is explicit owner configuration; there is no operational default.
	MinRetention        = 24 * time.Hour
	MaxRetention        = 30 * 24 * time.Hour
	MaxMaintenanceBatch = 64
)

// MaintenanceSummary contains counts only, never command/device identities,
// request/permit bytes or a returned reconnect result.
type MaintenanceSummary struct {
	Expired int `json:"expired"`
	Purged  int `json:"purged"`
}

// Maintain processes at most batch commands using one trusted whole-millisecond
// cutoff and one owner transaction. It is not a runtime-role or HTTP operation.
// Expiry is housekeeping even when the original request authority was revoked:
// it acquires no authority locks, invokes no Guard, and reads no result/permit.
// It takes command row locks only, never a later authority or advisory lock.
// Retention starts at the original command expiry, so completion/cancellation
// cannot shorten the command TTL or the historical receipt's retention window.
func (s *Store) Maintain(ctx context.Context, now time.Time, retention time.Duration, batch int) (MaintenanceSummary, error) {
	var db *sql.DB
	if s != nil {
		db = s.db
	}
	return Maintain(ctx, db, now, retention, batch)
}

// Maintain runs a bounded owner operation without configuring live reconnect
// request authority. It applies the same database owner check as Store.Maintain.
func Maintain(ctx context.Context, db *sql.DB, now time.Time, retention time.Duration, batch int) (MaintenanceSummary, error) {
	var empty MaintenanceSummary
	if now.Before(time.UnixMilli(1)) || now.After(time.UnixMilli(supportstatus.MaxInteger)) ||
		!now.Equal(time.UnixMilli(now.UnixMilli())) || retention < MinRetention || retention > MaxRetention ||
		retention%time.Millisecond != 0 || batch < 1 || batch > MaxMaintenanceBatch {
		return empty, supportstatus.ErrInvalid
	}
	if db == nil || ctx == nil {
		return empty, ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return empty, ErrUnavailable
	}
	defer tx.Rollback()
	if err = owner(ctx, tx); err != nil {
		return empty, err
	}
	at, cutoff := now.UnixMilli(), now.UnixMilli()-retention.Milliseconds()
	rows, err := tx.QueryContext(ctx, `SELECT c.id,c.device,c.request_hash,c.state FROM public.managed_support_reconnect_commands c
	 WHERE c.expires_at_ms<=$1 AND (c.state='requested'
	 OR (c.state IN ('completed','canceled','expired') AND c.expires_at_ms<=$2))
	 ORDER BY c.expires_at_ms,c.id LIMIT $3 FOR UPDATE OF c SKIP LOCKED`, at, cutoff, batch)
	if err != nil {
		return empty, ErrUnavailable
	}
	type candidate struct{ id, device, hash, state string }
	candidates := make([]candidate, 0, batch)
	for rows.Next() {
		var c candidate
		if rows.Scan(&c.id, &c.device, &c.hash, &c.state) != nil || !digest(c.id) || !digest(c.hash) {
			_ = rows.Close()
			return empty, ErrUnavailable
		}
		candidates = append(candidates, c)
	}
	err = rows.Err()
	if closeErr := rows.Close(); err != nil || closeErr != nil {
		return empty, ErrUnavailable
	}
	var summary MaintenanceSummary
	for _, c := range candidates {
		query := `DELETE FROM public.managed_support_reconnect_commands WHERE id=$1 AND state IN ('completed','canceled','expired') AND expires_at_ms<=$2`
		boundary, action, after := cutoff, "support.reconnect.purge", ""
		if c.state == "requested" {
			query = `UPDATE public.managed_support_reconnect_commands SET state='expired' WHERE id=$1 AND state='requested' AND expires_at_ms<=$2`
			boundary, action, after = at, "support.reconnect.expire", c.hash
		}
		changed, err := tx.ExecContext(ctx, query, c.id, boundary)
		if err != nil {
			return empty, ErrUnavailable
		}
		count, err := changed.RowsAffected()
		if err != nil || count != 1 {
			return empty, ErrUnavailable
		}
		// Deleting a command uses its declared child FKs. No device, account or
		// authority row is deleted or looked up.
		// A service actor is distinct from the original requesting administrator.
		_, err = tx.ExecContext(ctx, `INSERT INTO public.catalog_audit(actor,action,target,request_id,observed_at,before_hash,after_hash,outcome)
		 VALUES('',$1,$2,$3,$4,$3,$5,'allowed')`, action, c.device, c.id, now.Unix(), after)
		if err != nil {
			return empty, ErrUnavailable
		}
		if c.state == "requested" {
			summary.Expired++
		} else {
			summary.Purged++
		}
	}
	if tx.Commit() != nil {
		return empty, ErrUnavailable
	}
	return summary, nil
}
