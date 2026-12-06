package telemetry

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"regexp"
)

var ErrErasureDenied = errors.New("telemetry_erasure_denied")
var ErrErasureConflict = errors.New("telemetry_erasure_operation_conflict")
var erasureOperationID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

const erasureBatchRows = 1024

type ErasureTarget struct {
	DeviceID      string `json:"deviceId"`
	Owner         string `json:"owner"`
	KeyThumbprint string `json:"keyThumbprint"`
}

func (t ErasureTarget) Validate() error {
	for _, value := range []string{t.DeviceID, t.Owner, t.KeyThumbprint} {
		if !opaque.MatchString(value) {
			return ErrInvalid
		}
		decoded, err := base64.RawURLEncoding.Strict().DecodeString(value)
		if err != nil || len(decoded) != sha256.Size {
			return ErrInvalid
		}
	}
	return nil
}

func (ErasureTarget) String() string   { return "ErasureTarget([redacted])" }
func (ErasureTarget) GoString() string { return "ErasureTarget([redacted])" }

type ErasureReceipt struct {
	Events       int64 `json:"events"`
	Windows      int64 `json:"windows"`
	Observations int64 `json:"observations"`
	Remaining    bool  `json:"remaining"`
}

// EraseRevokedDevice removes one bounded batch. The same UUID only reads
// its immutable receipt; advance with a new UUID when Remaining is true.
func EraseRevokedDevice(ctx context.Context, db *sql.DB, database, operation string, target ErasureTarget) (ErasureReceipt, error) {
	if ctx == nil || db == nil || len(database) < 1 || len(database) > 63 || !erasureOperationID.MatchString(operation) || target.Validate() != nil {
		return ErasureReceipt{}, ErrInvalid
	}
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return ErasureReceipt{}, ErrUnavailable
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, "SET LOCAL search_path TO pg_catalog, pg_temp"); err != nil {
		return ErasureReceipt{}, ErrUnavailable
	}
	var owned bool
	if err := tx.QueryRowContext(ctx, erasureAuthority, database).Scan(&owned); err != nil {
		return ErasureReceipt{}, ErrUnavailable
	}
	if !owned {
		return ErasureReceipt{}, ErrErasureDenied
	}
	var locked bool
	if err := tx.QueryRowContext(ctx, `SELECT pg_try_advisory_xact_lock(hashtextextended($1,0))`,
		"syn443/telemetry-erasure/v1/"+operation).Scan(&locked); err != nil || !locked {
		return ErasureReceipt{}, ErrUnavailable
	}
	// Ingestion and revocation lock the account first, then the device. Any
	// upload admitted before revocation has finished when these locks are held.
	var owner string
	if err := tx.QueryRowContext(ctx, `SELECT owner FROM public.identity_accounts WHERE owner=$1 FOR UPDATE`, target.Owner).Scan(&owner); err != nil {
		return ErasureReceipt{}, erasureBindingError(err)
	}
	var active, matches bool
	if err := tx.QueryRowContext(ctx, `SELECT active,owner=$2 AND jkt=$3 FROM public.identity_devices WHERE id=$1 FOR UPDATE`,
		target.DeviceID, target.Owner, target.KeyThumbprint).Scan(&active, &matches); err != nil {
		return ErasureReceipt{}, erasureBindingError(err)
	}
	if active || !matches {
		return ErasureReceipt{}, ErrErasureDenied
	}
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM public.identity_sessions WHERE device=$1 AND active)`, target.DeviceID).
		Scan(&active); err != nil {
		return ErasureReceipt{}, ErrUnavailable
	}
	if active {
		return ErasureReceipt{}, ErrErasureDenied
	}
	digest := sha256.Sum256([]byte("syn443/telemetry-erasure-target/v1\n" + target.Owner + "\n" + target.DeviceID + "\n" + target.KeyThumbprint))
	binding := base64.RawURLEncoding.EncodeToString(digest[:])
	var receipt ErasureReceipt
	var previous string
	err = tx.QueryRowContext(ctx, `SELECT binding_hash,erased_events,erased_windows,erased_observations,remaining
		FROM public.identity_telemetry_erasures WHERE operation=$1`, operation).
		Scan(&previous, &receipt.Events, &receipt.Windows, &receipt.Observations, &receipt.Remaining)
	switch {
	case err == nil:
		if previous != binding {
			return ErasureReceipt{}, ErrErasureConflict
		}
	case errors.Is(err, sql.ErrNoRows):
		receipt, err = eraseTelemetryBatch(ctx, tx, target.DeviceID, operation, binding)
		if err != nil {
			return ErasureReceipt{}, err
		}
	default:
		return ErasureReceipt{}, ErrUnavailable
	}
	if tx.Commit() != nil {
		return ErasureReceipt{}, ErrUnavailable
	}
	return receipt, nil
}

func erasureBindingError(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return ErrErasureDenied
	}
	return ErrUnavailable
}

const erasureAuthority = `SELECT EXISTS (
	SELECT 1 FROM pg_database d WHERE d.datname=current_database() AND d.datname::text=$1
	AND current_user=session_user AND pg_get_userbyid(d.datdba)=current_user
	AND (SELECT count(*)=7 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
		WHERE n.nspname='public' AND c.relkind='r' AND c.relowner=d.datdba AND c.relname IN (
			'identity_accounts','identity_devices','identity_sessions','identity_telemetry_events',
			'identity_telemetry_windows','identity_runtime_observations','identity_telemetry_erasures'))
)`

func eraseTelemetryBatch(ctx context.Context, tx *sql.Tx, device, operation, binding string) (ErasureReceipt, error) {
	var locked bool
	if err := tx.QueryRowContext(ctx, retentionLock).Scan(&locked); err != nil || !locked {
		return ErasureReceipt{}, ErrUnavailable
	}
	var receipt ErasureReceipt
	err := tx.QueryRowContext(ctx, `WITH events AS (
		SELECT event_id FROM public.identity_telemetry_events WHERE device=$1 ORDER BY event_id LIMIT $2
	), windows AS (
		SELECT period FROM public.identity_telemetry_windows WHERE device=$1 ORDER BY period LIMIT $2
	), erased_events AS (
		DELETE FROM public.identity_telemetry_events t USING events e WHERE t.device=$1 AND t.event_id=e.event_id RETURNING 1
	), erased_windows AS (
		DELETE FROM public.identity_telemetry_windows t USING windows w WHERE t.device=$1 AND t.period=w.period RETURNING 1
	), erased_observations AS (
		DELETE FROM public.identity_runtime_observations WHERE device=$1 RETURNING 1
	)
	SELECT (SELECT count(*) FROM erased_events),(SELECT count(*) FROM erased_windows),(SELECT count(*) FROM erased_observations)`,
		device, erasureBatchRows).Scan(&receipt.Events, &receipt.Windows, &receipt.Observations)
	if err != nil {
		return ErasureReceipt{}, ErrUnavailable
	}
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM public.identity_telemetry_events WHERE device=$1)
		OR EXISTS(SELECT 1 FROM public.identity_telemetry_windows WHERE device=$1)`, device).Scan(&receipt.Remaining); err != nil {
		return ErasureReceipt{}, ErrUnavailable
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO public.identity_telemetry_erasures
		(operation,binding_hash,erased_events,erased_windows,erased_observations,remaining) VALUES ($1,$2,$3,$4,$5,$6)`,
		operation, binding, receipt.Events, receipt.Windows, receipt.Observations, receipt.Remaining); err != nil {
		return ErasureReceipt{}, ErrUnavailable
	}
	return receipt, nil
}
