package deviceprovisioning

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"database/sql"
	_ "embed"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/nd4y/syn443-control-plane/internal/supportarchive"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
)

// ArchivePolicySchema is an explicit owner prerequisite. No startup, runtime
// installer, publisher role, worker or endpoint consumes it.
//
//go:embed support_archive_policy_schema.sql
var ArchivePolicySchema string

// ArchiveOwnerPolicy has a distinct POLICY signing key and public CONFIG roots.
// Its admission dependency supplies existing owner storage/authority checks,
// never receipt verification or CONFIG signing. Issue reads no proof bytes.
type ArchiveOwnerPolicy struct {
	admission                *ArchiveOwnerAdmission
	kid                      string
	key                      *ecdsa.PrivateKey
	configRoots, policyRoots map[string]*ecdsa.PublicKey
}

func (*ArchiveOwnerPolicy) String() string     { return "ArchiveOwnerPolicy([redacted])" }
func (s *ArchiveOwnerPolicy) GoString() string { return s.String() }

func NewArchiveOwnerPolicy(admission *ArchiveOwnerAdmission, kid string, key *ecdsa.PrivateKey, configRoots, policyRoots map[string]*ecdsa.PublicKey) (*ArchiveOwnerPolicy, error) {
	if admission == nil || admission.store == nil || admission.store.DB == nil || admission.head == nil || kid == "" || key == nil || len(configRoots) == 0 || len(policyRoots) == 0 {
		return nil, enrollment.ErrDenied
	}
	return &ArchiveOwnerPolicy{admission, kid, key, configRoots, policyRoots}, nil
}

// ArchiveOwnerPermit is a portable assertion held by the owner caller. It is
// not a transport/session authorization or evidence of foreground consent.
// Generic JSON/fmt must not accidentally expose either compact or bindings.
type ArchiveOwnerPermit struct {
	Command supportarchive.Command `json:"-"`
	Compact string                 `json:"-"`
}

func (ArchiveOwnerPermit) String() string     { return "ArchiveOwnerPermit([redacted])" }
func (v ArchiveOwnerPermit) GoString() string { return v.String() }

type archivePolicyRecord struct {
	archiveConfigurationRecord
	permit                         []byte
	permitHash, permitApprovalHash string
	issued, permitUntil            int64
	proofPresent                   bool
}

func (archivePolicyRecord) String() string     { return "ArchivePolicyRecord([redacted])" }
func (r archivePolicyRecord) GoString() string { return r.String() }
func (r *archivePolicyRecord) clear()          { r.archiveConfigurationRecord.clear(); clear(r.permit) }

// Deliberately separate from the CONFIG loader: no SELECT receipt, decrypt,
// OIDC token or protected proof copy exists on the POLICY path.
func readArchivePolicy(ctx context.Context, tx *sql.Tx, id string, locked bool) (archivePolicyRecord, error) {
	var r archivePolicyRecord
	query := `SELECT c.command,c.input,c.device,c.requested_by,c.request_id,c.input_hash,c.request_hash,c.request_grant_incarnation,
 c.requested_at_ms,c.expires_at_ms,a.body_hash,a.receipt_hash,a.admitted_at_ms,a.admission_until_ms
 FROM public.managed_support_archive_commands c JOIN public.managed_support_archive_admissions a ON a.command_id=c.id WHERE c.id=$1`
	if locked {
		query += ` FOR UPDATE OF c`
	}
	err := tx.QueryRowContext(ctx, query, id).Scan(&r.command, &r.input, &r.device, &r.actor, &r.requestID, &r.inputHash, &r.requestHash, &r.incarnation,
		&r.requested, &r.expires, &r.bodyHash, &r.receiptHash, &r.accepted, &r.until)
	if err != nil {
		return r, enrollment.ErrDenied
	}
	query = `SELECT approval,approval_hash,approved_at_ms,expires_at_ms FROM public.managed_support_archive_approvals WHERE command_id=$1`
	if locked {
		query += ` FOR SHARE`
	}
	if err = tx.QueryRowContext(ctx, query, id).Scan(&r.approval, &r.approvalHash, &r.approved, &r.approvalUntil); err != nil {
		return r, enrollment.ErrDenied
	}
	if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM public.managed_support_archive_admission_proofs WHERE command_id=$1)`, id).Scan(&r.proofPresent); err != nil {
		return r, enrollment.ErrUnavailable
	}
	err = tx.QueryRowContext(ctx, `SELECT permit,permit_hash,approval_hash,issued_at_ms,expires_at_ms FROM public.managed_support_archive_permits WHERE command_id=$1`, id).
		Scan(&r.permit, &r.permitHash, &r.permitApprovalHash, &r.issued, &r.permitUntil)
	if err != nil && err != sql.ErrNoRows {
		return r, enrollment.ErrUnavailable
	}
	return r, nil
}

func archivePolicyOwner(ctx context.Context, tx *sql.Tx) error {
	if archiveConfigurationOwner(ctx, tx) != nil {
		return enrollment.ErrDenied
	}
	var owner bool
	if tx.QueryRowContext(ctx, `SELECT COALESCE((SELECT relkind='r' AND pg_get_userbyid(relowner)=current_user FROM pg_catalog.pg_class
 WHERE oid=to_regclass('public.managed_support_archive_permits')),false)`).Scan(&owner) != nil || !owner {
		return enrollment.ErrDenied
	}
	return nil
}

func sameArchivePolicy(a, b archivePolicyRecord) bool {
	return sameArchiveConfiguration(a.archiveConfigurationRecord, b.archiveConfigurationRecord) && bytes.Equal(a.approval, b.approval) &&
		a.approvalHash == b.approvalHash && a.approved == b.approved && a.approvalUntil == b.approvalUntil && !a.proofPresent && !b.proofPresent
}

// Issue holds original authority and exact first CONFIG bytes while signing and
// recording the first portable POLICY permit. Exact retry never invokes a
// signer or renews a deadline. Nothing is installed or scheduled by this call.
func (s *ArchiveOwnerPolicy) Issue(ctx context.Context, id string, now time.Time) (ArchiveOwnerPermit, error) {
	zero := ArchiveOwnerPermit{}
	if s == nil || s.admission == nil || s.admission.store == nil || s.admission.store.DB == nil || s.admission.head == nil || ctx == nil || ctx.Err() != nil ||
		!archiveAdmissionDigest(id) || now.Before(time.UnixMilli(1)) || now.After(time.UnixMilli(supportstatus.MaxInteger-900000)) {
		return zero, enrollment.ErrDenied
	}
	step, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	started := time.Now()
	current := func() time.Time { return now.Add(time.Since(started)) }
	read, err := s.admission.store.DB.BeginTx(step, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return zero, enrollment.ErrUnavailable
	}
	defer read.Rollback()
	if archivePolicyOwner(step, read) != nil {
		return zero, enrollment.ErrDenied
	}
	snapshot, err := readArchivePolicy(step, read, id, false)
	defer snapshot.clear()
	if err != nil {
		return zero, err
	}
	if read.Commit() != nil {
		return zero, enrollment.ErrUnavailable
	}
	command, request, err := snapshot.decode(id)
	if err != nil || snapshot.proofPresent || len(snapshot.approval) == 0 {
		return zero, enrollment.ErrDenied
	}
	v := &verifiedArchiveAdmission{actor: snapshot.actor, requestID: snapshot.requestID, id: id, request: request, untilMs: snapshot.until}
	tx, err := s.admission.store.DB.BeginTx(step, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return zero, enrollment.ErrUnavailable
	}
	defer tx.Rollback()
	if archivePolicyOwner(step, tx) != nil {
		return zero, enrollment.ErrDenied
	}
	authority, err := s.admission.authority(step, tx, v, current())
	if err != nil {
		return zero, err
	}
	if _, err = tx.ExecContext(step, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "support-archive/"+id); err != nil {
		return zero, enrollment.ErrUnavailable
	}
	saved, err := readArchivePolicy(step, tx, id, true)
	defer saved.clear()
	if err != nil {
		return zero, err
	}
	if !sameArchivePolicy(snapshot, saved) || saved.incarnation != authority.incarnation || command.KeyThumbprint != authority.key ||
		command.AuthorizationBinding != authority.binding || command.SecurityEpoch != authority.epoch || command.RevocationFloor != authority.floor {
		return zero, enrollment.ErrDenied
	}
	operator := supportarchive.OperatorBinding{RequesterHash: saved.actor, GrantIncarnation: saved.incarnation, UntilMs: min(saved.until, authority.until, command.ExpiresAtMs)}
	firstApproval := string(saved.approval)
	approval, err := policy.VerifySupportArchiveApproval(firstApproval, command, operator, s.configRoots, current())
	if err != nil || identity.Hash(saved.approval) != saved.approvalHash || approval.ApprovedAtMs != saved.approved || approval.ExpiresAtMs != saved.approvalUntil {
		return zero, enrollment.ErrDenied
	}
	// The first CONFIG producer's exact audit is part of the retained chain.
	var audited bool
	err = tx.QueryRowContext(step, `SELECT count(*)=1 FROM public.catalog_audit WHERE actor=$1 AND action='support.archive.approve'
 AND target=$2 AND request_id=$3 AND observed_at=$4 AND before_hash=$5 AND after_hash=$6 AND outcome='allowed'`,
		saved.actor, saved.device, saved.requestID, saved.approved/1000, saved.receiptHash, saved.approvalHash).Scan(&audited)
	if err != nil || !audited {
		return zero, enrollment.ErrDenied
	}
	deadline := min(operator.UntilMs, approval.ExpiresAtMs)
	live := supportarchive.LiveBinding{TargetDevice: command.TargetDevice, KeyThumbprint: authority.key, AuthorizationBinding: authority.binding,
		SecurityEpoch: authority.epoch, RevocationFloor: authority.floor, UntilMs: deadline}
	if current().UnixMilli() >= deadline {
		return zero, enrollment.ErrDenied
	}
	compact := string(saved.permit)
	created := len(saved.permit) == 0
	if created {
		compact, err = policy.IssueSupportArchivePermit(command, firstApproval, s.configRoots, s.kid, s.key, live, operator, current())
		if err != nil {
			return zero, enrollment.ErrDenied
		}
	}
	verified, err := policy.VerifySupportArchivePermit(compact, firstApproval, command, live, operator, s.configRoots, s.policyRoots, current())
	if err != nil || verified.ApprovalHash != saved.approvalHash {
		return zero, enrollment.ErrDenied
	}
	claims := verified.Claims
	if !created && (verified.PermitHash != saved.permitHash || saved.permitApprovalHash != saved.approvalHash || claims.IssuedAtMs != saved.issued || claims.ExpiresAtMs != saved.permitUntil) {
		return zero, enrollment.ErrDenied
	}
	if created {
		if _, err = tx.ExecContext(step, `INSERT INTO public.managed_support_archive_permits(command_id,permit,permit_hash,approval_hash,issued_at_ms,expires_at_ms)
 VALUES($1,$2,$3,$4,$5,$6)`, id, []byte(compact), verified.PermitHash, verified.ApprovalHash, claims.IssuedAtMs, claims.ExpiresAtMs); err != nil {
			return zero, enrollment.ErrUnavailable
		}
		err = tx.QueryRowContext(step, `WITH a AS (INSERT INTO public.catalog_audit(actor,action,target,request_id,observed_at,before_hash,after_hash,outcome)
 VALUES($1,'support.archive.issue',$2,$3,$4,$5,$6,'allowed') RETURNING *) SELECT count(*)=1 AND COALESCE(bool_and(actor=$1 AND action='support.archive.issue'
 AND target=$2 AND request_id=$3 AND observed_at=$4 AND before_hash=$5 AND after_hash=$6 AND outcome='allowed'),false) FROM a`,
			saved.actor, saved.device, saved.requestID, claims.IssuedAtMs/1000, saved.approvalHash, verified.PermitHash).Scan(&audited)
		if err != nil || !audited {
			return zero, enrollment.ErrUnavailable
		}
	} else {
		err = tx.QueryRowContext(step, `SELECT count(*)=1 FROM public.catalog_audit WHERE actor=$1 AND action='support.archive.issue'
 AND target=$2 AND request_id=$3 AND observed_at=$4 AND before_hash=$5 AND after_hash=$6 AND outcome='allowed'`,
			saved.actor, saved.device, saved.requestID, claims.IssuedAtMs/1000, saved.approvalHash, verified.PermitHash).Scan(&audited)
		if err != nil || !audited {
			return zero, enrollment.ErrDenied
		}
	}
	deadline = min(deadline, claims.ExpiresAtMs)
	final, err := s.admission.authority(step, tx, v, current())
	if err != nil || final != authority || step.Err() != nil || current().UnixMilli() >= deadline {
		return zero, enrollment.ErrDenied
	}
	if tx.Commit() != nil {
		return zero, enrollment.ErrUnavailable
	}
	// A committed first permit stays durable if projection is suppressed. The
	// follow-up bounded transaction rechecks the exact original operator too.
	epoch, err := s.admission.head(step)
	if err != nil || epoch != authority.epoch || step.Err() != nil || current().UnixMilli() >= deadline {
		return zero, enrollment.ErrUnavailable
	}
	post, err := s.admission.store.DB.BeginTx(step, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return zero, enrollment.ErrUnavailable
	}
	defer post.Rollback()
	if archivePolicyOwner(step, post) != nil {
		return zero, enrollment.ErrUnavailable
	}
	after, err := s.admission.authority(step, post, v, current())
	if err != nil || after != authority || step.Err() != nil || current().UnixMilli() >= deadline {
		return zero, enrollment.ErrUnavailable
	}
	if post.Commit() != nil {
		return zero, enrollment.ErrUnavailable
	}
	epoch, err = s.admission.head(step)
	if err != nil || epoch != authority.epoch || step.Err() != nil || current().UnixMilli() >= deadline {
		return zero, enrollment.ErrUnavailable
	}
	return ArchiveOwnerPermit{command, compact}, nil
}
