package supportreconnectstore

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"database/sql"
	"errors"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
)

// Issuer is trusted server configuration, never wire input. A retry needs the
// same trusted CONFIG/POLICY roots but does not use the POLICY private key.
type Issuer struct {
	ConfigRoots, PolicyRoots map[string]*ecdsa.PublicKey
	PolicyKeyID              string
	PolicyKey                *ecdsa.PrivateKey
}

func (Issuer) String() string   { return "SupportReconnectIssuer([redacted])" }
func (Issuer) GoString() string { return "SupportReconnectIssuer([redacted])" }

type IssuedPermit struct {
	Compact, Hash           string
	IssuedAtMs, ExpiresAtMs int64
}

func (IssuedPermit) String() string   { return "SupportReconnectPermit([redacted])" }
func (IssuedPermit) GoString() string { return "SupportReconnectPermit([redacted])" }

type issued struct {
	value    IssuedPermit
	approval string
}

func readIssued(ctx context.Context, tx *sql.Tx, id string) (issued, error) {
	var row issued
	var raw, approval []byte
	var approvalHash string
	err := tx.QueryRowContext(ctx, `SELECT approval,approval_hash,permit,permit_hash,issued_at_ms,expires_at_ms
	 FROM public.managed_support_reconnect_permits WHERE command_id=$1`, id).Scan(&approval, &approvalHash, &raw, &row.value.Hash, &row.value.IssuedAtMs, &row.value.ExpiresAtMs)
	if err != nil {
		return issued{}, err
	}
	if len(raw) == 0 || len(raw) > supportstatus.MaxSignedBytes || len(approval) == 0 || len(approval) > supportstatus.MaxSignedBytes ||
		identity.Hash(raw) != row.value.Hash || identity.Hash(approval) != approvalHash {
		return issued{}, ErrUnavailable
	}
	row.value.Compact, row.approval = string(raw), string(approval)
	return row, nil
}
func validateIssued(row issued, command supportstatus.ReconnectCommand, a authority, issuer Issuer, at time.Time) (supportstatus.ReconnectPermitClaims, error) {
	// CONFIG freshness is checked at original issuance, never refreshed on retry.
	approval, err := policy.VerifySupportReconnectApproval(row.approval, command, a.operator, issuer.ConfigRoots, time.UnixMilli(row.value.IssuedAtMs))
	if err != nil || supportstatus.ValidateReconnectOriginalOperator(approval, command, a.operator, at.UnixMilli()) != nil {
		return supportstatus.ReconnectPermitClaims{}, ErrDenied
	}
	permit, err := policy.VerifySupportReconnectPermit(row.value.Compact, command, a.live, issuer.PolicyRoots, at)
	if err != nil || permit.IssuedAtMs != row.value.IssuedAtMs || permit.ExpiresAtMs != row.value.ExpiresAtMs ||
		permit.IssuedAtMs < approval.ApprovedAtMs || permit.ExpiresAtMs > approval.ExpiresAtMs || permit.ExpiresAtMs > a.operator.UntilMs {
		return supportstatus.ReconnectPermitClaims{}, ErrDenied
	}
	return permit, nil
}

func (s *Store) Issue(ctx context.Context, requestID, id, approval string, issuer Issuer, now time.Time) (IssuedPermit, error) {
	if len(approval) == 0 || len(approval) > supportstatus.MaxSignedBytes {
		return IssuedPermit{}, supportstatus.ErrInvalid
	}
	op, err := s.load(ctx, id, "support.reconnect.permit.issue", "", requestID, nil, "", now)
	if err != nil {
		return IssuedPermit{}, err
	}
	defer op.tx.Rollback()
	if op.row.State != "requested" {
		return IssuedPermit{}, supportstatus.ErrConflict
	}
	a, err := s.authorize(ctx, op.tx, op.check, op.current())
	if err != nil {
		return IssuedPermit{}, err
	}
	row, err := readIssued(ctx, op.tx, id)
	exists := err == nil
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return IssuedPermit{}, ErrUnavailable
	}
	if exists {
		if row.approval != approval {
			return IssuedPermit{}, supportstatus.ErrConflict
		}
	} else {
		signed, err := policy.IssueSupportReconnectPermit(op.row.Command, approval, issuer.ConfigRoots, issuer.PolicyKeyID, issuer.PolicyKey, a.live, a.operator, op.current())
		if err != nil {
			return IssuedPermit{}, ErrDenied
		}
		claims, err := policy.VerifySupportReconnectPermit(signed, op.row.Command, a.live, issuer.PolicyRoots, op.current())
		if err != nil {
			return IssuedPermit{}, ErrDenied
		}
		row = issued{value: IssuedPermit{Compact: signed, Hash: identity.Hash([]byte(signed)), IssuedAtMs: claims.IssuedAtMs, ExpiresAtMs: claims.ExpiresAtMs}, approval: approval}
	}
	fence := func(a authority, at time.Time) error {
		_, err := validateIssued(row, op.row.Command, a, issuer, at)
		return err
	}
	if err = fence(a, op.current()); err != nil {
		return IssuedPermit{}, err
	}
	if !exists {
		_, err = op.tx.ExecContext(ctx, `INSERT INTO public.managed_support_reconnect_permits(command_id,approval,approval_hash,permit,permit_hash,issued_at_ms,expires_at_ms)
		 VALUES($1,$2,$3,$4,$5,$6,$7)`, id, []byte(approval), identity.Hash([]byte(approval)), []byte(row.value.Compact), row.value.Hash, row.value.IssuedAtMs, row.value.ExpiresAtMs)
		if err != nil {
			return IssuedPermit{}, ErrUnavailable
		}
	}
	if err = s.finish(ctx, op, row.value.Hash, fence); err != nil {
		return IssuedPermit{}, err
	}
	return row.value, nil
}

// Accept reads the first persisted permit under the command lock. First and
// exact repeated responses both require current original authority and the live
// original permit window; historical expired replay is deliberately rejected.
func (s *Store) Accept(ctx context.Context, device, requestID, id string, raw []byte, issuer Issuer, now time.Time) (supportstatus.ReconnectReceipt, error) {
	if len(raw) == 0 || len(raw) > supportstatus.MaxDocumentBytes {
		return supportstatus.ReconnectReceipt{}, supportstatus.ErrInvalid
	}
	raw = append([]byte(nil), raw...)
	result, err := supportstatus.DecodeReconnectResult(raw)
	if err != nil || result.CommandID != id {
		return supportstatus.ReconnectReceipt{}, supportstatus.ErrInvalid
	}
	op, err := s.load(ctx, id, "support.reconnect.result.accept", device, requestID, &result, identity.Hash(raw), now)
	if err != nil {
		return supportstatus.ReconnectReceipt{}, err
	}
	defer op.tx.Rollback()
	if device != op.row.Command.TargetDevice {
		return supportstatus.ReconnectReceipt{}, ErrDenied
	}
	if op.row.State != "requested" && op.row.State != "completed" {
		return supportstatus.ReconnectReceipt{}, supportstatus.ErrConflict
	}
	permit, err := readIssued(ctx, op.tx, id)
	if err != nil {
		return supportstatus.ReconnectReceipt{}, ErrDenied
	}
	prior, _ := supportstatus.NewReconnectReceipt(op.row.Command)
	first := op.row.State == "requested"
	if !first {
		var original, receiptRaw []byte
		var hash, permitHash string
		var accepted int64
		if op.tx.QueryRowContext(ctx, `SELECT result,receipt,result_hash,permit_hash,accepted_at_ms FROM public.managed_support_reconnect_results WHERE command_id=$1`, id).
			Scan(&original, &receiptRaw, &hash, &permitHash, &accepted) != nil {
			return supportstatus.ReconnectReceipt{}, ErrUnavailable
		}
		if !bytes.Equal(original, raw) {
			return supportstatus.ReconnectReceipt{}, supportstatus.ErrConflict
		}
		prior, err = supportstatus.DecodeReconnectReceipt(receiptRaw)
		resultHash, _ := supportstatus.ReconnectResultHash(result)
		if err != nil || !bytes.Equal(receiptRaw, canonical(prior)) || prior.ResultHash != hash || hash != resultHash || prior.AcceptedAtMs != accepted ||
			permitHash != result.PermitHash || prior.State != string(result.Disposition) {
			return supportstatus.ReconnectReceipt{}, ErrUnavailable
		}
		op.check.Action = "support.reconnect.result.retry"
	}
	a, err := s.authorize(ctx, op.tx, op.check, op.current())
	if err != nil {
		return supportstatus.ReconnectReceipt{}, err
	}
	claims, err := validateIssued(permit, op.row.Command, a, issuer, op.current())
	if err != nil {
		return supportstatus.ReconnectReceipt{}, err
	}
	next, err := supportstatus.TransitionReconnect(op.row.Command, claims, a.live, permit.value.Hash, prior, result, op.current().UnixMilli())
	if err != nil {
		return supportstatus.ReconnectReceipt{}, err
	}
	fence := func(a authority, at time.Time) error {
		p, err := validateIssued(permit, op.row.Command, a, issuer, at)
		if err != nil {
			return err
		}
		_, err = supportstatus.TransitionReconnect(op.row.Command, p, a.live, permit.value.Hash, next, result, at.UnixMilli())
		return err
	}
	if first {
		_, err = op.tx.ExecContext(ctx, `INSERT INTO public.managed_support_reconnect_results(command_id,result_hash,permit_hash,result,receipt,accepted_at_ms)
		 VALUES($1,$2,$3,$4,$5,$6)`, id, next.ResultHash, result.PermitHash, raw, canonical(next), next.AcceptedAtMs)
		if err != nil {
			return supportstatus.ReconnectReceipt{}, ErrUnavailable
		}
		if _, err = op.tx.ExecContext(ctx, `UPDATE public.managed_support_reconnect_commands SET state='completed' WHERE id=$1`, id); err != nil {
			return supportstatus.ReconnectReceipt{}, ErrUnavailable
		}
	}
	if err = s.finish(ctx, op, next.ResultHash, fence); err != nil {
		return supportstatus.ReconnectReceipt{}, err
	}
	return next, nil
}
