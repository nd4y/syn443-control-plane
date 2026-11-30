package enrollment

import (
	"context"
	"crypto/ecdsa"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
)

const diagnosticResultPath = "/v1/device/diagnostic-window/counters"
const maxDiagnosticResultBody = 1024
const maxDiagnosticEvents = 4096

var diagnosticCounterFields = [...]string{"lifecycle", "recovery", "network", "dns", "transport", "engine", "engine_failure"}

type diagnosticResultReceipt struct {
	WindowID string `json:"windowId"`
	BodyHash string `json:"bodyHash"`
}

func decodeDiagnosticResult(raw []byte) (windowID string, counts [7]int, err error) {
	var body map[string]json.RawMessage
	var counters map[string]*int
	if len(raw) > maxDiagnosticResultBody || identity.Decode(raw, &body, true) != nil || len(body) != 2 ||
		identity.Decode(body["windowId"], &windowID, true) != nil || !overlayDigest(windowID) ||
		identity.Decode(body["counters"], &counters, true) != nil || len(counters) != len(diagnosticCounterFields) {
		return "", counts, identity.ErrInvalid
	}
	total := 0
	for i, field := range diagnosticCounterFields {
		count := counters[field]
		if count == nil || *count < 0 || *count > maxDiagnosticEvents {
			return "", counts, identity.ErrInvalid
		}
		counts[i] = *count
		total += *count
	}
	if total > maxDiagnosticEvents {
		return "", counts, identity.ErrInvalid
	}
	return windowID, counts, nil
}

func (s *Store) recordDiagnosticResult(ctx context.Context, binding Binding, token string, proof identity.Proof, raw []byte,
	roots map[string]*ecdsa.PublicKey, now time.Time) (any, error) {
	window, counts, err := decodeDiagnosticResult(raw)
	if err != nil {
		return nil, err
	}
	receipt := diagnosticResultReceipt{WindowID: window, BodyHash: identity.Hash(raw)}
	return s.WithDeviceSession(ctx, binding, token, proof, now, func(ctx context.Context, tx *sql.Tx, auth DeviceAuthority) (DeviceResult, error) {
		device := auth.Binding.Device
		deviceBinding := identity.Hash([]byte(auth.Binding.Jkt + "\x00" + auth.GrantHash))
		var signed, grant string
		var deadline, revision int64
		var sealed []byte
		err := tx.QueryRowContext(ctx, `SELECT permit,until_ms,policy_revision,policy_grant,publication
		  FROM public.diagnostic_window_result_authority($1,$2,$3,$4)`, now.UnixMilli(), window, device, deviceBinding).
			Scan(&signed, &deadline, &revision, &grant, &sealed)
		if errors.Is(err, sql.ErrNoRows) {
			return DeviceResult{}, ErrDenied
		}
		if err != nil {
			return DeviceResult{}, ErrUnavailable
		}
		if grant != auth.GrantHash {
			return DeviceResult{}, ErrDenied
		}
		bundle, err := s.Open(sealed, "publication/v1/"+device+"/"+formatInt(revision))
		if err != nil {
			return DeviceResult{}, ErrUnavailable
		}
		defer clear(bundle)
		document := string(bundle)
		current, err := policy.VerifyBound(document, roots, device, auth.Binding.Jkt, now)
		if err != nil || current.Revision != revision {
			return DeviceResult{}, ErrDenied
		}
		permit, err := policy.VerifyDiagnosticPermit(signed, document, current, roots, now)
		if err != nil || permit.WindowID != window || permit.ExpiresAtMs != deadline {
			return DeviceResult{}, ErrDenied
		}
		var outcome int
		err = tx.QueryRowContext(ctx, `SELECT public.diagnostic_window_record_result($1,$2,$3,$4,$5,$6,
		  ARRAY[$7::integer,$8::integer,$9::integer,$10::integer,$11::integer,$12::integer,$13::integer])`,
			now.UnixMilli(), window, device, deviceBinding, signed,
			receipt.BodyHash, counts[0], counts[1], counts[2], counts[3], counts[4], counts[5], counts[6]).
			Scan(&outcome)
		if err != nil {
			return DeviceResult{}, ErrUnavailable
		}
		switch outcome {
		case 1:
			return DeviceResult{Value: receipt, UntilMs: min(deadline, auth.AccountUntilMs, current.OfflineUntilMs)}, nil
		case 2:
			return DeviceResult{}, ErrConflict
		default:
			return DeviceResult{}, ErrDenied
		}
	})
}

// PruneDiagnosticResults removes a bounded batch using the shared identity
// clock. It runs in the ordinary worker even if no new permits are issued.
func (s *Store) PruneDiagnosticResults(ctx context.Context) error {
	var removed int
	return s.DB.QueryRowContext(ctx, `SELECT public.diagnostic_window_prune_results()`).Scan(&removed)
}
