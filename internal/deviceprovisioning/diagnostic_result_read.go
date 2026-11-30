package deviceprovisioning

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/catalog"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
)

const diagnosticWindowResultRead = "diagnostics.window.result.read"
const diagnosticWindowResultRetention = 24 * time.Hour

type DiagnosticCounterResult struct {
	Device       string                   `json:"device"`
	WindowID     string                   `json:"windowId"`
	ReceivedAtMs int64                    `json:"receivedAtMs"`
	Counters     diagnosticResultCounters `json:"counters"`
}

type diagnosticResultCounters struct {
	Lifecycle     int `json:"lifecycle"`
	Recovery      int `json:"recovery"`
	Network       int `json:"network"`
	DNS           int `json:"dns"`
	Transport     int `json:"transport"`
	Engine        int `json:"engine"`
	EngineFailure int `json:"engine_failure"`
}

func (DiagnosticCounterResult) String() string   { return "DiagnosticCounterResult([redacted])" }
func (DiagnosticCounterResult) GoString() string { return "DiagnosticCounterResult([redacted])" }

func (c *ConfigurationControl) diagnosticResult(ctx context.Context, actor string, envelope invitation.Envelope,
	until int64, current func() time.Time, authenticated bool) (DiagnosticCounterResult, error) {
	var payload map[string]json.RawMessage
	var device, window string
	if identity.Decode(envelope.Payload, &payload, true) != nil || len(payload) != 2 ||
		identity.Decode(payload["id"], &device, true) != nil || !configurationObjectID.MatchString(device) ||
		identity.Decode(payload["windowId"], &window, true) != nil {
		return DiagnosticCounterResult{}, enrollment.ErrDenied
	}
	packed, err := base64.RawURLEncoding.Strict().DecodeString(window)
	if err != nil || len(packed) != 32 || base64.RawURLEncoding.EncodeToString(packed) != window {
		return DiagnosticCounterResult{}, enrollment.ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tx, err := c.Store.DB.BeginTx(ctx, nil)
	if err != nil {
		return DiagnosticCounterResult{}, enrollment.ErrUnavailable
	}
	defer tx.Rollback()
	binding, err := requireDiagnosticWindowBinding(ctx, tx, actor, diagnosticWindowResultRead, device, current().Unix())
	if err != nil {
		return DiagnosticCounterResult{}, err
	}
	deadline := min(until, binding.until) * 1000
	if current().UnixMilli() >= deadline {
		return DiagnosticCounterResult{}, enrollment.ErrDenied
	}
	var canceled sql.NullInt64
	err = tx.QueryRowContext(ctx, `SELECT canceled_at_ms FROM managed_diagnostic_windows
	  WHERE device=$1 AND binding_hash=$2 AND id=$3 FOR SHARE`, device, binding.hash, window).Scan(&canceled)
	if errors.Is(err, sql.ErrNoRows) || current().UnixMilli() >= deadline {
		return DiagnosticCounterResult{}, enrollment.ErrDenied
	}
	if err != nil {
		return DiagnosticCounterResult{}, enrollment.ErrUnavailable
	}
	if !authenticated {
		// Before MFA, result availability has no effect on the response.
		return DiagnosticCounterResult{}, nil
	}
	if canceled.Valid {
		return DiagnosticCounterResult{}, catalog.ErrDiagnosticResultUnavailable
	}
	result := DiagnosticCounterResult{Device: device, WindowID: window}
	counts := &result.Counters
	err = tx.QueryRowContext(ctx, `SELECT received_at_ms,lifecycle,recovery,network,dns,transport,engine,engine_failure
	  FROM public.diagnostic_window_support_result($1,$2,$3,$4)`,
		current().UnixMilli(), actor, device, window).
		Scan(&result.ReceivedAtMs, &counts.Lifecycle, &counts.Recovery, &counts.Network, &counts.DNS,
			&counts.Transport, &counts.Engine, &counts.EngineFailure)
	if errors.Is(err, sql.ErrNoRows) {
		return DiagnosticCounterResult{}, catalog.ErrDiagnosticResultUnavailable
	}
	if err != nil {
		return DiagnosticCounterResult{}, enrollment.ErrUnavailable
	}
	retainedUntil := result.ReceivedAtMs + diagnosticWindowResultRetention.Milliseconds()
	authorizeRead := func() error {
		at := current().UnixMilli()
		if at >= deadline {
			return enrollment.ErrDenied
		}
		if at >= retainedUntil {
			return catalog.ErrDiagnosticResultUnavailable
		}
		return nil
	}
	if err = authorizeRead(); err != nil {
		return DiagnosticCounterResult{}, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO catalog_audit(actor,action,target,request_id,observed_at,before_hash,after_hash,outcome)
	  VALUES($1,$2,$3,$4,$5,'','','read')`, actor, diagnosticWindowResultRead, device, envelope.RequestID, current().Unix()); err != nil {
		return DiagnosticCounterResult{}, enrollment.ErrUnavailable
	}
	if err = authorizeRead(); err != nil {
		return DiagnosticCounterResult{}, err
	}
	if tx.Commit() != nil {
		return DiagnosticCounterResult{}, enrollment.ErrUnavailable
	}
	if err = authorizeRead(); err != nil {
		return DiagnosticCounterResult{}, err
	}
	return result, nil
}
