package deviceprovisioning

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
)

const (
	diagnosticWindowCreate = "diagnostics.window.create"
	diagnosticWindowGet    = "diagnostics.window.get"
	diagnosticWindowCancel = "diagnostics.window.cancel"
	diagnosticWindowMaxTTL = 900
	diagnosticWindowLimit  = 32
	diagnosticWindowRetry  = 24 * time.Hour
)

func diagnosticWindowAction(action string) bool {
	return action == diagnosticWindowCreate || action == diagnosticWindowGet || action == diagnosticWindowCancel
}

type diagnosticWindowInput struct {
	ID         string          `json:"id"`
	WindowID   json.RawMessage `json:"windowId"`
	TTLSeconds json.RawMessage `json:"ttlSeconds"`
}

// DiagnosticWindow is administrative request metadata. It represents no client
// consent, signed permit, collection, or upload state.
type DiagnosticWindow struct {
	Device        string `json:"device"`
	WindowID      string `json:"windowId,omitempty"`
	State         string `json:"state"`
	RequestedAtMs int64  `json:"requestedAtMs,omitempty"`
	ExpiresAtMs   int64  `json:"expiresAtMs,omitempty"`
}

func (DiagnosticWindow) String() string   { return "DiagnosticWindow([redacted])" }
func (DiagnosticWindow) GoString() string { return "DiagnosticWindow([redacted])" }

type diagnosticWindowBinding struct {
	hash  string
	until int64
}

func requireDiagnosticWindowBinding(ctx context.Context, tx *sql.Tx, actor, action, device string, now int64) (diagnosticWindowBinding, error) {
	var thumbprint, grantHash string
	var accountUntil, aclUntil int64
	err := tx.QueryRowContext(ctx, `SELECT d.jkt,a.grant_hash,a.valid_until,acl.expires
	  FROM identity_devices d JOIN identity_accounts a ON a.owner=d.owner
	  JOIN catalog_acl acl ON acl.actor=$1 AND acl.action=$2 AND acl.target_kind='device' AND acl.target_id=d.id
	  WHERE d.id=$3 AND d.active AND d.approved AND a.enabled AND a.valid_until>$4 AND acl.expires>$4
	  FOR SHARE OF d,a,acl`, actor, action, device, now).Scan(&thumbprint, &grantHash, &accountUntil, &aclUntil)
	if err == sql.ErrNoRows {
		return diagnosticWindowBinding{}, enrollment.ErrDenied
	}
	if err != nil {
		return diagnosticWindowBinding{}, enrollment.ErrUnavailable
	}
	return diagnosticWindowBinding{
		hash:  identity.Hash([]byte(thumbprint + "\x00" + grantHash)),
		until: min(accountUntil, aclUntil),
	}, nil
}

func scanDiagnosticWindow(row *sql.Row, device string, now int64) (DiagnosticWindow, int, error) {
	result := DiagnosticWindow{Device: device}
	var canceled sql.NullInt64
	var ttl int
	if err := row.Scan(&result.WindowID, &result.RequestedAtMs, &result.ExpiresAtMs, &canceled, &ttl); err != nil {
		return DiagnosticWindow{}, 0, err
	}
	result.State = "requested"
	switch {
	case canceled.Valid:
		result.State = "canceled"
	case result.ExpiresAtMs <= now:
		result.State = "expired"
	}
	return result, ttl, nil
}

func (c *ConfigurationControl) diagnosticWindow(ctx context.Context, actor string, envelope invitation.Envelope, until int64, now time.Time, receipt *invitation.Receipt) (DiagnosticWindow, error) {
	action := envelope.Action
	var input diagnosticWindowInput
	var windowID string
	var ttl int
	switch {
	case identity.DecodeConfiguration(envelope.Payload, &input) != nil || !configurationObjectID.MatchString(input.ID):
		return DiagnosticWindow{}, enrollment.ErrDenied
	case action == diagnosticWindowCreate:
		if input.WindowID != nil || json.Unmarshal(input.TTLSeconds, &ttl) != nil || ttl < 60 || ttl > diagnosticWindowMaxTTL {
			return DiagnosticWindow{}, enrollment.ErrDenied
		}
		windowID = identity.Hash([]byte(action + "\x00" + actor + "\x00" + envelope.RequestID))
	case action == diagnosticWindowGet:
		if input.WindowID != nil || input.TTLSeconds != nil {
			return DiagnosticWindow{}, enrollment.ErrDenied
		}
	case action == diagnosticWindowCancel:
		if input.TTLSeconds != nil || json.Unmarshal(input.WindowID, &windowID) != nil || len(windowID) != 43 || !configurationObjectID.MatchString(windowID) {
			return DiagnosticWindow{}, enrollment.ErrDenied
		}
	default:
		return DiagnosticWindow{}, enrollment.ErrDenied
	}

	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	started := time.Now()
	current := func() time.Time { return now.Add(time.Since(started)) }
	tx, err := c.Store.DB.BeginTx(ctx, nil)
	if err != nil {
		return DiagnosticWindow{}, enrollment.ErrUnavailable
	}
	defer tx.Rollback()
	binding, err := requireDiagnosticWindowBinding(ctx, tx, actor, action, input.ID, current().Unix())
	if err != nil {
		return DiagnosticWindow{}, err
	}
	// Serialize window activity without holding a write lock on VPN identity.
	if _, err = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('diagnostic-window/v1/' || $1,0))`, input.ID); err != nil {
		return DiagnosticWindow{}, enrollment.ErrUnavailable
	}
	deadline := min(until, binding.until)
	if current().Unix() >= deadline {
		return DiagnosticWindow{}, enrollment.ErrDenied
	}
	at := current().UnixMilli()
	readExact := func() (DiagnosticWindow, int, error) {
		return scanDiagnosticWindow(tx.QueryRowContext(ctx, `SELECT id,requested_at_ms,expires_at_ms,canceled_at_ms,ttl_seconds
		  FROM managed_diagnostic_windows WHERE device=$1 AND binding_hash=$2 AND id=$3`, input.ID, binding.hash, windowID), input.ID, at)
	}
	if receipt == nil {
		// A missing or foreign cancellation target must not yield a sign-in hint.
		if action == diagnosticWindowCancel {
			if _, _, err = readExact(); err != nil {
				return DiagnosticWindow{}, enrollment.ErrDenied
			}
		}
		return DiagnosticWindow{}, nil
	}

	var result DiagnosticWindow
	outcome := ""
	switch action {
	case diagnosticWindowCreate:
		result, outcome, err = createDiagnosticWindow(ctx, tx, actor, input.ID, binding, windowID, ttl, at, readExact)
	case diagnosticWindowGet:
		result, _, err = scanDiagnosticWindow(tx.QueryRowContext(ctx, `SELECT id,requested_at_ms,expires_at_ms,canceled_at_ms,ttl_seconds
		  FROM managed_diagnostic_windows WHERE device=$1 AND binding_hash=$2
		  ORDER BY request_order DESC,requested_at_ms DESC,canceled_at_ms NULLS FIRST,id LIMIT 1`, input.ID, binding.hash), input.ID, at)
		if err == sql.ErrNoRows {
			result, err = DiagnosticWindow{Device: input.ID, State: "none"}, nil
		} else if err != nil {
			err = enrollment.ErrUnavailable
		}
		outcome = "read"
	case diagnosticWindowCancel:
		cancelRequest := identity.Hash([]byte(action + "\x00" + actor + "\x00" + envelope.RequestID))
		result, outcome, err = cancelDiagnosticWindow(ctx, tx, input.ID, binding.hash, windowID, cancelRequest, at, readExact)
	}
	if err != nil {
		return DiagnosticWindow{}, err
	}
	if action == diagnosticWindowCreate && outcome == "requested" {
		original, encodeErr := json.Marshal(receipt)
		if encodeErr != nil || len(original) > 24576 {
			return DiagnosticWindow{}, enrollment.ErrDenied
		}
		protected := c.Store.Seal(original, diagnosticReceiptAAD(result.WindowID))
		clear(original)
		if _, err = tx.ExecContext(ctx, `INSERT INTO managed_diagnostic_window_admissions(window_id,expires_at_ms,receipt)
		  VALUES($1,$2,$3)`, result.WindowID, min(result.ExpiresAtMs, until*1000), protected); err != nil {
			return DiagnosticWindow{}, enrollment.ErrUnavailable
		}
	}
	if current().Unix() >= deadline {
		return DiagnosticWindow{}, enrollment.ErrDenied
	}
	if outcome != "" {
		if _, err = tx.ExecContext(ctx, `INSERT INTO catalog_audit(actor,action,target,request_id,observed_at,before_hash,after_hash,outcome)
		  VALUES($1,$2,$3,$4,$5,'','',$6)`, actor, action, input.ID, envelope.RequestID, current().Unix(), outcome); err != nil {
			return DiagnosticWindow{}, enrollment.ErrUnavailable
		}
	}
	if current().Unix() >= deadline {
		return DiagnosticWindow{}, enrollment.ErrDenied
	}
	if err = tx.Commit(); err != nil {
		return DiagnosticWindow{}, enrollment.ErrUnavailable
	}
	if current().Unix() >= deadline {
		return DiagnosticWindow{}, enrollment.ErrDenied
	}
	if result.State == "requested" && result.ExpiresAtMs <= current().UnixMilli() {
		result.State = "expired"
	}
	return result, nil
}

func createDiagnosticWindow(ctx context.Context, tx *sql.Tx, actor, device string, binding diagnosticWindowBinding, id string, ttl int, at int64,
	readExact func() (DiagnosticWindow, int, error)) (DiagnosticWindow, string, error) {
	prior, previousTTL, err := readExact()
	if err == nil {
		if ttl != previousTTL {
			return DiagnosticWindow{}, "", enrollment.ErrConflict
		}
		return prior, "", nil
	}
	if err != sql.ErrNoRows {
		return DiagnosticWindow{}, "", enrollment.ErrUnavailable
	}
	if _, err = tx.ExecContext(ctx, `DELETE FROM managed_diagnostic_windows WHERE device=$1 AND expires_at_ms<=$2`,
		device, at-diagnosticWindowRetry.Milliseconds()); err != nil {
		return DiagnosticWindow{}, "", enrollment.ErrUnavailable
	}
	// A request can arrive before an older transaction finishes and then
	// wait on the same device lock. Its wall clock may precede a canceled
	// predecessor. Order the retained set inside the lock, independently
	// of timestamps, without extending any deadline or reordering retries.
	var active, retained int
	var requestOrder int64
	if err = tx.QueryRowContext(ctx, `SELECT count(*) FILTER(WHERE binding_hash=$2 AND canceled_at_ms IS NULL AND expires_at_ms>$3),count(*),COALESCE(MAX(request_order),0)+1
	  FROM managed_diagnostic_windows WHERE device=$1`, device, binding.hash, at).Scan(&active, &retained, &requestOrder); err != nil {
		return DiagnosticWindow{}, "", enrollment.ErrUnavailable
	}
	if active != 0 || retained >= diagnosticWindowLimit {
		return DiagnosticWindow{}, "", enrollment.ErrConflict
	}
	expires := min(at+int64(ttl)*1000, binding.until*1000)
	if expires <= at {
		return DiagnosticWindow{}, "", enrollment.ErrDenied
	}
	effect, err := tx.ExecContext(ctx, `INSERT INTO managed_diagnostic_windows(id,device,binding_hash,requested_by,ttl_seconds,requested_at_ms,expires_at_ms,request_order)
	  VALUES($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT (id) DO NOTHING`, id, device, binding.hash, actor, ttl, at, expires, requestOrder)
	if err != nil {
		return DiagnosticWindow{}, "", enrollment.ErrUnavailable
	}
	rows, err := effect.RowsAffected()
	if err != nil {
		return DiagnosticWindow{}, "", enrollment.ErrUnavailable
	}
	if rows != 1 {
		return DiagnosticWindow{}, "", enrollment.ErrConflict
	}
	return DiagnosticWindow{Device: device, WindowID: id, State: "requested", RequestedAtMs: at, ExpiresAtMs: expires}, "requested", nil
}

func cancelDiagnosticWindow(ctx context.Context, tx *sql.Tx, device, binding, windowID, cancelRequest string, at int64,
	readExact func() (DiagnosticWindow, int, error)) (DiagnosticWindow, string, error) {
	result, _, err := readExact()
	if err == sql.ErrNoRows {
		return DiagnosticWindow{}, "", enrollment.ErrDenied
	}
	if err != nil {
		return DiagnosticWindow{}, "", enrollment.ErrUnavailable
	}
	if result.State != "requested" {
		return result, "", nil
	}
	effect, err := tx.ExecContext(ctx, `UPDATE managed_diagnostic_windows SET canceled_at_ms=$1,cancel_request=$2
	  WHERE device=$3 AND binding_hash=$4 AND id=$5 AND canceled_at_ms IS NULL AND expires_at_ms>$1`,
		max(at, result.RequestedAtMs), cancelRequest, device, binding, windowID)
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return DiagnosticWindow{}, "", enrollment.ErrConflict
	}
	if err != nil {
		return DiagnosticWindow{}, "", enrollment.ErrUnavailable
	}
	rows, err := effect.RowsAffected()
	if err != nil || rows != 1 {
		return DiagnosticWindow{}, "", enrollment.ErrUnavailable
	}
	result.State = "canceled"
	return result, "canceled", nil
}
