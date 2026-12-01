package supportstatusauthority

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
)

var ErrUnavailable = errors.New("support status epoch alignment unavailable")

type EpochAlignment struct {
	Epoch   int64 `json:"epoch"`
	Changed bool  `json:"changed"`
}

// AlignDatabaseEpoch adopts an already-persisted external epoch during owner
// initialization or isolated recovery. Expected zero denotes an absent row.
func AlignDatabaseEpoch(ctx context.Context, db *sql.DB, head EpochHead, expected int64) (EpochAlignment, error) {
	var empty EpochAlignment
	if ctx == nil || ctx.Err() != nil || db == nil || head == nil || expected < 0 || expected > supportstatus.MaxInteger {
		return empty, ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	desired, err := head(ctx)
	if err != nil || desired < 1 || desired > supportstatus.MaxInteger || desired < expected || ctx.Err() != nil {
		return empty, ErrDenied
	}
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return empty, ErrUnavailable
	}
	defer tx.Rollback()
	if !owner(ctx, tx) {
		return empty, ErrDenied
	}
	// Serialize an empty-table initialization as well as an existing-row
	// alignment. No account/device or support command is updated.
	if _, err := tx.ExecContext(ctx, `LOCK TABLE public.managed_support_status_epoch IN SHARE ROW EXCLUSIVE MODE`); err != nil {
		return empty, ErrUnavailable
	}
	var current int64
	err = tx.QueryRowContext(ctx, `SELECT security_epoch FROM public.managed_support_status_epoch WHERE singleton FOR UPDATE`).Scan(&current)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return empty, ErrUnavailable
	}
	if current != desired && (current != expected || desired < current) {
		return empty, ErrDenied
	}
	var changed bool
	if current != desired {
		if err := writeEpochAlignment(ctx, tx, current, desired); err != nil {
			return empty, err
		}
		changed = true
	}
	confirmed, err := head(ctx)
	if err != nil || confirmed != desired || ctx.Err() != nil {
		return empty, ErrDenied
	}
	if tx.Commit() != nil {
		return empty, ErrUnavailable
	}
	confirmed, err = head(ctx)
	if err != nil || confirmed != desired || ctx.Err() != nil {
		return empty, ErrUnavailable
	}
	return EpochAlignment{Epoch: desired, Changed: changed}, nil
}

func writeEpochAlignment(ctx context.Context, tx *sql.Tx, current, desired int64) error {
	query := `UPDATE public.managed_support_status_epoch SET security_epoch=$2 WHERE singleton AND security_epoch=$1`
	if current == 0 {
		query = `INSERT INTO public.managed_support_status_epoch(singleton,security_epoch) SELECT true,$2::bigint WHERE $1::bigint=0`
	}
	result, err := tx.ExecContext(ctx, query, current, desired)
	if err != nil {
		return ErrUnavailable
	}
	n, err := result.RowsAffected()
	if err != nil || n != 1 {
		return ErrUnavailable
	}
	before, after := strconv.FormatInt(current, 10), strconv.FormatInt(desired, 10)
	_, err = tx.ExecContext(ctx, `INSERT INTO public.catalog_audit(actor,action,target,request_id,observed_at,before_hash,after_hash,outcome)
	 VALUES('','support.status.epoch.align','support-status-epoch',$1,floor(extract(epoch FROM clock_timestamp()))::bigint,$2,$3,'allowed')`,
		identity.Hash([]byte(before+"\x00"+after)), identity.Hash([]byte(before)), identity.Hash([]byte(after)))
	if err != nil {
		return ErrUnavailable
	}
	return nil
}
