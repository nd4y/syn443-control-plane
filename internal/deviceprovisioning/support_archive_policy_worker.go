package deviceprovisioning

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"database/sql"
	_ "embed"
	"math/big"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/nd4y/syn443-control-plane/internal/supportarchive"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusauthority"
)

// Explicit owner prerequisite only; no installer or startup caller.
//
//go:embed support_archive_policy_worker.sql
var archivePolicyWorkerSchema string

// SupportArchivePolicyIssuer holds only a restricted publisher connection,
// CONFIG public roots and a distinct POLICY signer. It never opens a receipt.
type SupportArchivePolicyIssuer struct {
	store                    *enrollment.Store
	head                     supportstatusauthority.EpochHead
	kid                      string
	key                      *ecdsa.PrivateKey
	configRoots, policyRoots map[string]*ecdsa.PublicKey
}

func (*SupportArchivePolicyIssuer) String() string     { return "ArchivePolicyIssuer([redacted])" }
func (p *SupportArchivePolicyIssuer) GoString() string { return p.String() }

func NewSupportArchivePolicyIssuer(store *enrollment.Store, head supportstatusauthority.EpochHead,
	kid string, key *ecdsa.PrivateKey, configRoots, policyRoots map[string]*ecdsa.PublicKey) (*SupportArchivePolicyIssuer, error) {
	if store == nil || store.DB == nil || head == nil || kid == "" || key == nil || key.D == nil ||
		!validReconnectPolicyPublicKey(&key.PublicKey) || key.D.Sign() <= 0 || key.D.Cmp(elliptic.P256().Params().N) >= 0 ||
		len(configRoots) == 0 || len(policyRoots) == 0 || !validReconnectPolicyPublicKey(policyRoots[kid]) || !key.PublicKey.Equal(policyRoots[kid]) {
		return nil, enrollment.ErrDenied
	}
	x, y := elliptic.P256().ScalarBaseMult(key.D.Bytes())
	if x.Cmp(key.X) != 0 || y.Cmp(key.Y) != 0 {
		return nil, enrollment.ErrDenied
	}
	for name, c := range configRoots {
		if name == "" || !validReconnectPolicyPublicKey(c) {
			return nil, enrollment.ErrDenied
		}
		if _, overlap := policyRoots[name]; overlap {
			return nil, enrollment.ErrDenied
		}
		for policyName, p := range policyRoots {
			if policyName == "" || !validReconnectPolicyPublicKey(p) || c.Equal(p) {
				return nil, enrollment.ErrDenied
			}
		}
	}
	copyRoots := func(roots map[string]*ecdsa.PublicKey) map[string]*ecdsa.PublicKey {
		out := make(map[string]*ecdsa.PublicKey, len(roots))
		for name, root := range roots {
			out[name] = &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).Set(root.X), Y: new(big.Int).Set(root.Y)}
		}
		return out
	}
	configs, policies := copyRoots(configRoots), copyRoots(policyRoots)
	pinned := &ecdsa.PrivateKey{PublicKey: *policies[kid], D: new(big.Int).Set(key.D)}
	return &SupportArchivePolicyIssuer{store: store, head: head, kid: kid, key: pinned, configRoots: configs, policyRoots: policies}, nil
}

func archivePolicyRuntimeRole(ctx context.Context, tx *sql.Tx) error {
	var allowed bool
	err := tx.QueryRowContext(ctx, `SELECT current_user='syn443_identity_publisher' AND session_user='syn443_identity_publisher'
 AND NOT has_schema_privilege(current_user,'public','CREATE')
 AND EXISTS(SELECT 1 FROM pg_roles r WHERE r.rolname=current_user AND NOT(r.rolsuper OR r.rolinherit OR r.rolbypassrls OR r.rolcreatedb OR r.rolcreaterole)
  AND NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid))
 AND NOT EXISTS(SELECT 1 FROM (VALUES('public.managed_support_archive_commands'),('public.managed_support_archive_admissions'),
  ('public.managed_support_archive_admission_proofs'),('public.managed_support_archive_approvals'),('public.managed_support_archive_permits')) forbidden(tbl)
  WHERE has_table_privilege(current_user,forbidden.tbl,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
  OR has_any_column_privilege(current_user,forbidden.tbl,'SELECT,INSERT,UPDATE,REFERENCES'))`).Scan(&allowed)
	if err != nil || !allowed {
		return enrollment.ErrDenied
	}
	return nil
}

type archivePolicyScope struct {
	record archivePolicyRecord
	until  int64
}

func readRestrictedArchivePolicy(ctx context.Context, tx *sql.Tx, id string, epoch int64, at time.Time) (archivePolicyScope, error) {
	var s archivePolicyScope
	r := &s.record
	err := tx.QueryRowContext(ctx, `SELECT command,input,device,actor,request_id,input_hash,request_hash,request_grant_incarnation,
 requested_at_ms,expires_at_ms,body_hash,receipt_hash,admitted_at_ms,admission_until_ms,
 approval,approval_hash,approved_at_ms,approval_until_ms,permit,permit_hash,permit_approval_hash,issued_at_ms,permit_until_ms,authority_until_ms
 FROM public.managed_support_archive_policy_fence($1,$2,$3)`, id, epoch, at.UnixMilli()).Scan(
		&r.command, &r.input, &r.device, &r.actor, &r.requestID, &r.inputHash, &r.requestHash, &r.incarnation, &r.requested, &r.expires,
		&r.bodyHash, &r.receiptHash, &r.accepted, &r.until, &r.approval, &r.approvalHash, &r.approved, &r.approvalUntil,
		&r.permit, &r.permitHash, &r.permitApprovalHash, &r.issued, &r.permitUntil, &s.until)
	if err != nil {
		r.clear()
		return archivePolicyScope{}, supportStatusConfigSQLError(err)
	}
	if _, _, err = r.decode(id); err != nil || s.until <= at.UnixMilli() || s.until > min(r.until, r.expires, r.approvalUntil) {
		r.clear()
		return archivePolicyScope{}, enrollment.ErrDenied
	}
	return s, nil
}

// RunOnce issues at most one original permit. A lost reply cannot cause the
// completed command to be selected or signed again on a later pass.
func (p *SupportArchivePolicyIssuer) RunOnce(ctx context.Context, now time.Time) (bool, error) {
	_, created, err := p.issue(ctx, "", now)
	return created, err
}

// An exact ID is an internal retry/fixture seam, never a remote targeting API.
func (p *SupportArchivePolicyIssuer) issue(ctx context.Context, id string, now time.Time) (ArchiveOwnerPermit, bool, error) {
	zero := ArchiveOwnerPermit{}
	if p == nil || p.store == nil || p.store.DB == nil || p.head == nil || ctx == nil || ctx.Err() != nil ||
		now.Before(time.UnixMilli(1)) || now.After(time.UnixMilli(supportstatus.MaxInteger-900000)) || id != "" && !archiveAdmissionDigest(id) {
		return zero, false, enrollment.ErrDenied
	}
	step, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	started := time.Now()
	current := func() time.Time { return now.Add(time.Since(started)) }
	epoch, err := readSupportStatusEpoch(step, p.head)
	if err != nil {
		return zero, false, err
	}
	tx, err := p.store.DB.BeginTx(step, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	// One trusted time anchor per transaction. SQL adds elapsed since BEGIN,
	// including dispatch/role checks and lock waits; never renew it per call.
	anchor := current()
	if err != nil {
		return zero, false, enrollment.ErrUnavailable
	}
	defer tx.Rollback()
	if err = archivePolicyRuntimeRole(step, tx); err != nil {
		return zero, false, err
	}
	if id == "" {
		var selected sql.NullString
		err = tx.QueryRowContext(step, `SELECT public.managed_support_archive_policy_candidate($1,$2)`, epoch, current().UnixMilli()).Scan(&selected)
		if err != nil {
			return zero, false, supportStatusConfigSQLError(err)
		}
		if !selected.Valid {
			confirmed, e := readSupportStatusEpoch(step, p.head)
			if e != nil || confirmed != epoch {
				return zero, false, enrollment.ErrDenied
			}
			return zero, false, nil
		}
		id = selected.String
	}
	snapshot, err := readRestrictedArchivePolicy(step, tx, id, epoch, anchor)
	defer snapshot.record.clear()
	if err != nil {
		return zero, false, err
	}
	saved := &snapshot.record
	command, _, err := saved.decode(id)
	if err != nil || command.SecurityEpoch != epoch {
		return zero, false, enrollment.ErrDenied
	}
	operator := supportarchive.OperatorBinding{RequesterHash: saved.actor, GrantIncarnation: saved.incarnation, UntilMs: snapshot.until}
	live := supportarchive.LiveBinding{TargetDevice: command.TargetDevice, KeyThumbprint: command.KeyThumbprint, AuthorizationBinding: command.AuthorizationBinding,
		SecurityEpoch: command.SecurityEpoch, RevocationFloor: command.RevocationFloor, UntilMs: snapshot.until}
	approval, err := policy.VerifySupportArchiveApproval(string(saved.approval), command, operator, p.configRoots, current())
	if err != nil || approval.ApprovedAtMs != saved.approved || approval.ExpiresAtMs != saved.approvalUntil {
		return zero, false, enrollment.ErrDenied
	}
	compact := string(saved.permit)
	created := len(saved.permit) == 0
	if created {
		compact, err = policy.IssueSupportArchivePermit(command, string(saved.approval), p.configRoots, p.kid, p.key, live, operator, current())
		if err != nil {
			return zero, false, enrollment.ErrDenied
		}
	}
	verified, err := policy.VerifySupportArchivePermit(compact, string(saved.approval), command, live, operator, p.configRoots, p.policyRoots, current())
	if err != nil || verified.ApprovalHash != saved.approvalHash {
		return zero, false, enrollment.ErrDenied
	}
	claims := verified.Claims
	if !created && (verified.PermitHash != saved.permitHash || saved.permitApprovalHash != saved.approvalHash || claims.IssuedAtMs != saved.issued || claims.ExpiresAtMs != saved.permitUntil) {
		return zero, false, enrollment.ErrDenied
	}
	deadline := min(snapshot.until, claims.ExpiresAtMs)
	confirmed, err := readSupportStatusEpoch(step, p.head)
	if err != nil || confirmed != epoch {
		return zero, false, enrollment.ErrDenied
	}
	if created {
		var recorded bool
		err = tx.QueryRowContext(step, `SELECT public.managed_support_archive_policy_record($1,$2,$3,$4,$5,$6,$7,$8)`, id, epoch, anchor.UnixMilli(), saved.requestHash, saved.approvalHash, []byte(compact), claims.IssuedAtMs, claims.ExpiresAtMs).Scan(&recorded)
		if err != nil {
			return zero, false, supportStatusConfigSQLError(err)
		}
		if !recorded {
			return zero, false, enrollment.ErrUnavailable
		}
	}
	final, err := readRestrictedArchivePolicy(step, tx, id, epoch, anchor)
	defer final.record.clear()
	if err != nil {
		return zero, false, err
	}
	if !sameArchivePolicy(*saved, final.record) || final.until < deadline || !bytes.Equal(final.record.permit, []byte(compact)) || final.record.permitHash != verified.PermitHash ||
		final.record.permitApprovalHash != verified.ApprovalHash || final.record.issued != claims.IssuedAtMs || final.record.permitUntil != claims.ExpiresAtMs {
		return zero, false, enrollment.ErrDenied
	}
	confirmed, err = readSupportStatusEpoch(step, p.head)
	if err != nil || confirmed != epoch || current().UnixMilli() >= deadline || step.Err() != nil {
		return zero, false, enrollment.ErrDenied
	}
	if tx.Commit() != nil {
		return zero, false, enrollment.ErrUnavailable
	}
	confirmed, err = readSupportStatusEpoch(step, p.head)
	if err != nil || confirmed != epoch || current().UnixMilli() >= deadline || step.Err() != nil {
		return zero, false, enrollment.ErrUnavailable
	}
	// No cached authority after commit. Reacquire the same original SQL fences
	// in a new bounded transaction, including both exact first audit links.
	post, err := p.store.DB.BeginTx(step, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	postAnchor := current()
	if err != nil {
		return zero, false, enrollment.ErrUnavailable
	}
	defer post.Rollback()
	if archivePolicyRuntimeRole(step, post) != nil {
		return zero, false, enrollment.ErrUnavailable
	}
	after, err := readRestrictedArchivePolicy(step, post, id, epoch, postAnchor)
	defer after.record.clear()
	if err != nil || !sameArchivePolicy(final.record, after.record) || !bytes.Equal(final.record.permit, after.record.permit) ||
		final.record.permitHash != after.record.permitHash || final.record.issued != after.record.issued || final.record.permitUntil != after.record.permitUntil || after.until < deadline ||
		current().UnixMilli() >= deadline || step.Err() != nil {
		return zero, false, enrollment.ErrUnavailable
	}
	if post.Commit() != nil {
		return zero, false, enrollment.ErrUnavailable
	}
	confirmed, err = readSupportStatusEpoch(step, p.head)
	if err != nil || confirmed != epoch || current().UnixMilli() >= deadline || step.Err() != nil {
		return zero, false, enrollment.ErrUnavailable
	}
	return ArchiveOwnerPermit{command, compact}, created, nil
}
