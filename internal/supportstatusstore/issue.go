package supportstatusstore

import (
	"context"
	"crypto/ecdsa"
	"database/sql"
	"errors"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
)

// IssuanceGuard derives the deadline from the exact authority rows already
// locked by Revalidate. It must not accept a caller-supplied/wire deadline or
// acquire a different authority under the command lock.
type IssuanceGuard interface {
	Guard
	PermitUntil(context.Context, *sql.Tx, Check, time.Time) (int64, error)
}

// Issuer is trusted server configuration, never an HTTP request. CONFIG and
// POLICY roots are independent, and the signing key must be a trusted POLICY key.
// A live exact retry does not need the private key and never signs again.
type Issuer struct {
	ConfigRoots map[string]*ecdsa.PublicKey
	PolicyRoots map[string]*ecdsa.PublicKey
	PolicyKeyID string
	PolicyKey   *ecdsa.PrivateKey
}

func (Issuer) String() string   { return "SupportStatusIssuer([redacted])" }
func (Issuer) GoString() string { return "SupportStatusIssuer([redacted])" }

type IssuedPermit struct {
	Compact     string
	Hash        string
	IssuedAtMs  int64
	ExpiresAtMs int64
}

func (IssuedPermit) String() string   { return "IssuedSupportStatusPermit([redacted])" }
func (IssuedPermit) GoString() string { return "IssuedSupportStatusPermit([redacted])" }

type issuedRecord struct {
	value        IssuedPermit
	approval     string
	approvalHash string
}

func readIssued(ctx context.Context, tx *sql.Tx, id string) (issuedRecord, error) {
	var row issuedRecord
	var signed, approval []byte
	err := tx.QueryRowContext(ctx, `SELECT approval,approval_hash,permit,permit_hash,issued_at_ms,expires_at_ms FROM public.managed_support_status_permits WHERE command_id=$1`, id).
		Scan(&approval, &row.approvalHash, &signed, &row.value.Hash, &row.value.IssuedAtMs, &row.value.ExpiresAtMs)
	if err != nil {
		return row, err
	}
	if len(signed) == 0 || len(signed) > supportstatus.MaxSignedBytes || len(approval) == 0 || len(approval) > supportstatus.MaxSignedBytes || identity.Hash(signed) != row.value.Hash || identity.Hash(approval) != row.approvalHash {
		return issuedRecord{}, ErrUnavailable
	}
	row.value.Compact, row.approval = string(signed), string(approval)
	return row, nil
}

// Issue stores one immutable CONFIG approval / POLICY permit pair. Only pending
// commands may be issued or explicitly retried. The exact approval is required
// on retry; a new approval cannot replace the first permit or extend its lease.
func (s *Store) Issue(ctx context.Context, requestID, id, approval string, issuer Issuer, now time.Time) (IssuedPermit, error) {
	if !identifier.MatchString(requestID) || len(approval) == 0 || len(approval) > supportstatus.MaxSignedBytes {
		return IssuedPermit{}, supportstatus.ErrInvalid
	}
	if s == nil {
		return IssuedPermit{}, ErrDenied
	}
	guard, ok := s.guard.(IssuanceGuard)
	if !ok {
		return IssuedPermit{}, ErrDenied
	}
	current := advancing(now)
	tx, err := s.begin(ctx, id)
	if err != nil {
		return IssuedPermit{}, err
	}
	defer tx.Rollback()
	prior, err := read(ctx, tx, id, false)
	if errors.Is(err, sql.ErrNoRows) {
		return IssuedPermit{}, ErrDenied
	}
	if err != nil {
		return IssuedPermit{}, ErrUnavailable
	}
	check := Check{Action: "support.status.permit.issue", RequestID: requestID, RequestedBy: prior.actor, InputHash: prior.inputHash, Command: prior.command, RequestGrantIncarnation: prior.incarnation}
	if err = s.authorize(ctx, tx, check, current()); err != nil {
		return IssuedPermit{}, err
	}
	prior, err = serializeExisting(ctx, tx, prior)
	if err != nil {
		return IssuedPermit{}, err
	}
	if err = s.authorize(ctx, tx, check, current()); err != nil {
		return IssuedPermit{}, err
	}
	if prior.receipt.State != "requested" {
		return IssuedPermit{}, supportstatus.ErrConflict
	}
	at := current()
	until, err := s.permitUntil(ctx, tx, guard, check, at)
	at = current()
	if err != nil || until <= at.UnixMilli() || until > supportstatus.MaxInteger {
		return IssuedPermit{}, ErrDenied
	}
	stored, err := readIssued(ctx, tx, id)
	exists := err == nil
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return IssuedPermit{}, ErrUnavailable
	}
	if exists {
		if stored.approvalHash != identity.Hash([]byte(approval)) || stored.approval != approval {
			return IssuedPermit{}, supportstatus.ErrConflict
		}
	} else {
		key := issuer.PolicyRoots[issuer.PolicyKeyID]
		if key == nil || issuer.PolicyKey == nil || !issuer.PolicyKey.PublicKey.Equal(key) {
			return IssuedPermit{}, ErrDenied
		}
		signed, err := policy.IssueSupportStatusPermit(prior.command, prior.actor, approval, issuer.ConfigRoots, issuer.PolicyKeyID, issuer.PolicyKey, until, at)
		if err != nil {
			return IssuedPermit{}, ErrDenied
		}
		permit, err := policy.VerifySupportStatusPermit(signed, prior.command, issuer.PolicyRoots, at)
		if err != nil {
			return IssuedPermit{}, ErrDenied
		}
		stored = issuedRecord{value: IssuedPermit{Compact: signed, Hash: identity.Hash([]byte(signed)), IssuedAtMs: permit.IssuedAtMs, ExpiresAtMs: permit.ExpiresAtMs}, approval: approval, approvalHash: identity.Hash([]byte(approval))}
	}
	validate := func(at time.Time, authorityUntil int64) error {
		// Approval freshness applies to the original issuance, not to an exact
		// retry. Rechecking signatures here never creates fresh authority.
		originalAt := time.UnixMilli(stored.value.IssuedAtMs)
		config, err := policy.VerifySupportStatusApproval(stored.approval, prior.command, prior.actor, issuer.ConfigRoots, originalAt)
		if err != nil {
			return ErrDenied
		}
		permit, err := policy.VerifySupportStatusPermit(stored.value.Compact, prior.command, issuer.PolicyRoots, at)
		if err != nil || permit.IssuedAtMs != stored.value.IssuedAtMs || permit.ExpiresAtMs != stored.value.ExpiresAtMs || permit.IssuedAtMs < config.ApprovedAtMs || permit.ExpiresAtMs > config.ExpiresAtMs || permit.ExpiresAtMs > authorityUntil {
			return ErrDenied
		}
		return nil
	}
	if err = validate(at, until); err != nil {
		return IssuedPermit{}, err
	}
	if !exists {
		if _, err = tx.ExecContext(ctx, `INSERT INTO public.managed_support_status_permits(command_id,approval,approval_hash,permit,permit_hash,issued_at_ms,expires_at_ms) VALUES($1,$2,$3,$4,$5,$6,$7)`, id, []byte(stored.approval), stored.approvalHash, []byte(stored.value.Compact), stored.value.Hash, stored.value.IssuedAtMs, stored.value.ExpiresAtMs); err != nil {
			return IssuedPermit{}, ErrUnavailable
		}
	}
	if err = audit(ctx, tx, check, check.Action, stored.value.Hash, current()); err != nil {
		return IssuedPermit{}, err
	}
	if err = s.authorize(ctx, tx, check, current()); err != nil {
		return IssuedPermit{}, err
	}
	at = current()
	until, err = s.permitUntil(ctx, tx, guard, check, at)
	at = current()
	if err != nil || until <= at.UnixMilli() || until > supportstatus.MaxInteger {
		return IssuedPermit{}, ErrDenied
	}
	if err = validate(at, until); err != nil {
		return IssuedPermit{}, err
	}
	if tx.Commit() != nil {
		return IssuedPermit{}, ErrUnavailable
	}
	return stored.value, nil
}
