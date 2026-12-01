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

// ArchiveConfigurationSchema is an explicit owner prerequisite, not a runtime
// installer. Installing it grants no API, publisher or worker access.
//
//go:embed support_archive_config_schema.sql
var ArchiveConfigurationSchema string

// ArchiveOwnerConfiguration opens only the first durable admission proof. It is
// deliberately not a ConfigurationPublisher or an active worker/backend.
type ArchiveOwnerConfiguration struct {
	admission *ArchiveOwnerAdmission
	kid       string
	key       *ecdsa.PrivateKey
	roots     map[string]*ecdsa.PublicKey
}

func (*ArchiveOwnerConfiguration) String() string     { return "ArchiveOwnerConfiguration([redacted])" }
func (s *ArchiveOwnerConfiguration) GoString() string { return s.String() }

func NewArchiveOwnerConfiguration(admission *ArchiveOwnerAdmission, kid string, key *ecdsa.PrivateKey, roots map[string]*ecdsa.PublicKey) (*ArchiveOwnerConfiguration, error) {
	if admission == nil || admission.store == nil || admission.store.DB == nil || admission.verifier == nil || admission.head == nil || kid == "" || key == nil || len(roots) == 0 {
		return nil, enrollment.ErrDenied
	}
	return &ArchiveOwnerConfiguration{admission, kid, key, roots}, nil
}

// ArchiveConfigurationView exposes neither CONFIG compact nor original proof.
// POLICY must later obtain and verify the exact compact through a separate
// trusted loader. This view cannot authorize a device or an upload.
type ArchiveConfigurationView struct {
	ApprovalHash              string
	ApprovedAtMs, ExpiresAtMs int64
}

func (ArchiveConfigurationView) String() string     { return "ArchiveConfigurationView([redacted])" }
func (v ArchiveConfigurationView) GoString() string { return v.String() }

type archiveConfigurationRecord struct {
	command, input, proof, approval                                                       []byte
	device, actor, requestID, inputHash, requestHash, bodyHash, receiptHash, approvalHash string
	incarnation, requested, expires, accepted, until, approved, approvalUntil             int64
}

func (archiveConfigurationRecord) String() string     { return "ArchiveConfigurationRecord([redacted])" }
func (r archiveConfigurationRecord) GoString() string { return r.String() }

func (r *archiveConfigurationRecord) clear() {
	clear(r.command)
	clear(r.input)
	clear(r.proof)
	clear(r.approval)
}

// Both phases use an owner transaction before reading any original ciphertext.
// The second read occurs after authority and command locks; proof locking is
// last, so independent expired-proof pruning cannot invert the authority order.
func readArchiveConfiguration(ctx context.Context, tx *sql.Tx, id string, locked bool) (archiveConfigurationRecord, error) {
	var r archiveConfigurationRecord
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
	query = `SELECT receipt FROM public.managed_support_archive_admission_proofs WHERE command_id=$1`
	if locked {
		query += ` FOR UPDATE`
	}
	if err = tx.QueryRowContext(ctx, query, id).Scan(&r.proof); err != nil && err != sql.ErrNoRows {
		r.clear()
		return r, enrollment.ErrUnavailable
	}
	err = tx.QueryRowContext(ctx, `SELECT approval,approval_hash,approved_at_ms,expires_at_ms FROM public.managed_support_archive_approvals WHERE command_id=$1`, id).
		Scan(&r.approval, &r.approvalHash, &r.approved, &r.approvalUntil)
	if err != nil && err != sql.ErrNoRows {
		r.clear()
		return r, enrollment.ErrUnavailable
	}
	return r, nil
}

func archiveConfigurationOwner(ctx context.Context, tx *sql.Tx) error {
	if archiveAdmissionOwner(ctx, tx) != nil {
		return enrollment.ErrDenied
	}
	var owner bool
	if tx.QueryRowContext(ctx, `SELECT COALESCE((SELECT relkind='r' AND pg_get_userbyid(relowner)=current_user FROM pg_catalog.pg_class
 WHERE oid=to_regclass('public.managed_support_archive_approvals')),false)`).Scan(&owner) != nil || !owner {
		return enrollment.ErrDenied
	}
	return nil
}

func (r archiveConfigurationRecord) decode(id string) (supportarchive.Command, supportarchive.Request, error) {
	c, e := supportarchive.DecodeCommand(r.command)
	q, qe := supportarchive.DecodeRequest(r.input)
	canonical, ce := policy.Canonical(r.command)
	h, he := supportarchive.CommandHash(c)
	input, ie := policy.Canonical(r.input)
	if e != nil || qe != nil || ce != nil || he != nil || ie != nil || !bytes.Equal(canonical, r.command) || !bytes.Equal(input, r.input) ||
		h != r.requestHash || identity.Hash(r.input) != r.inputHash || c.CommandID != id || c.TargetDevice != r.device ||
		c.RequestedAtMs != r.requested || c.ExpiresAtMs != r.expires || supportarchive.ValidateCommandForRequest(c, q) != nil ||
		archiveCommandID(r.actor, r.requestID) != id || !archiveAdmissionDigest(r.actor) || !configurationRequestID.MatchString(r.requestID) ||
		!archiveAdmissionDigest(r.bodyHash) || !archiveAdmissionDigest(r.receiptHash) || r.incarnation < 1 || r.incarnation > supportstatus.MaxInteger ||
		r.accepted < 1 || r.accepted%1000 != 0 || r.accepted > r.requested || r.until <= r.accepted || r.until-r.accepted > 180000 || r.until > r.expires {
		return c, q, enrollment.ErrDenied
	}
	return c, q, nil
}

func sameArchiveConfiguration(a, b archiveConfigurationRecord) bool {
	return bytes.Equal(a.command, b.command) && bytes.Equal(a.input, b.input) && a.device == b.device && a.actor == b.actor && a.requestID == b.requestID &&
		a.inputHash == b.inputHash && a.requestHash == b.requestHash && a.incarnation == b.incarnation && a.requested == b.requested && a.expires == b.expires &&
		a.bodyHash == b.bodyHash && a.receiptHash == b.receiptHash && a.accepted == b.accepted && a.until == b.until
}

// Approve signs one explicitly selected stored command. No caller supplies an
// actor, proof, claim, lifetime or current authority. Repeats return the first
// immutable metadata only while that original approval and authority are live.
func (s *ArchiveOwnerConfiguration) Approve(ctx context.Context, id string, now time.Time) (ArchiveConfigurationView, error) {
	zero := ArchiveConfigurationView{}
	if s == nil || s.admission == nil || s.admission.store == nil || s.admission.store.DB == nil || s.admission.verifier == nil || s.admission.head == nil ||
		ctx == nil || ctx.Err() != nil || !archiveAdmissionDigest(id) || now.Before(time.UnixMilli(1)) || now.After(time.UnixMilli(supportstatus.MaxInteger-900000)) {
		return zero, enrollment.ErrDenied
	}
	step, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	started := time.Now()
	current := func() time.Time { return now.Add(time.Since(started)) }
	// Original verification can contact its issuer, so it precedes row locks.
	// A consistent snapshot cannot mix the pre-consumption proof with a
	// concurrently committed approval. The mutation still uses current reads.
	read, err := s.admission.store.DB.BeginTx(step, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return zero, enrollment.ErrUnavailable
	}
	defer read.Rollback()
	if archiveConfigurationOwner(step, read) != nil {
		return zero, enrollment.ErrDenied
	}
	snapshot, err := readArchiveConfiguration(step, read, id, false)
	defer snapshot.clear()
	if err != nil {
		return zero, err
	}
	if read.Commit() != nil {
		return zero, enrollment.ErrUnavailable
	}
	command, request, err := snapshot.decode(id)
	if err != nil {
		return zero, err
	}
	var v *verifiedArchiveAdmission
	if len(snapshot.proof) > 0 {
		if len(snapshot.approval) > 0 {
			return zero, enrollment.ErrDenied
		}
		v, err = s.admission.verify(step, id, snapshot.proof, current())
		if err != nil {
			return zero, err
		}
		defer v.clear()
		if v.actor != snapshot.actor || v.requestID != snapshot.requestID || v.bodyHash != snapshot.bodyHash || v.sealedHash != snapshot.receiptHash ||
			v.acceptedMs != snapshot.accepted || !bytes.Equal(v.input, snapshot.input) || snapshot.until > v.untilMs {
			return zero, enrollment.ErrDenied
		}
	} else {
		if len(snapshot.approval) == 0 {
			return zero, enrollment.ErrDenied
		}
		// Only the separately verified first CONFIG signature can replace the
		// now-consumed proof on retry; no new assertion is created on this path.
		v = &verifiedArchiveAdmission{actor: snapshot.actor, requestID: snapshot.requestID, id: id, request: request, untilMs: snapshot.until}
	}
	tx, err := s.admission.store.DB.BeginTx(step, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return zero, enrollment.ErrUnavailable
	}
	defer tx.Rollback()
	if archiveConfigurationOwner(step, tx) != nil {
		return zero, enrollment.ErrDenied
	}
	authority, err := s.admission.authority(step, tx, v, current())
	if err != nil {
		return zero, err
	}
	if _, err = tx.ExecContext(step, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "support-archive/"+id); err != nil {
		return zero, enrollment.ErrUnavailable
	}
	saved, err := readArchiveConfiguration(step, tx, id, true)
	defer saved.clear()
	if err != nil {
		return zero, err
	}
	if !sameArchiveConfiguration(snapshot, saved) || saved.incarnation != authority.incarnation || command.KeyThumbprint != authority.key ||
		command.AuthorizationBinding != authority.binding || command.SecurityEpoch != authority.epoch || command.RevocationFloor != authority.floor {
		return zero, enrollment.ErrDenied
	}
	deadline := min(saved.until, authority.until, command.ExpiresAtMs, v.untilMs)
	if current().UnixMilli() < command.RequestedAtMs || current().UnixMilli() >= deadline {
		return zero, enrollment.ErrDenied
	}
	operator := supportarchive.OperatorBinding{RequesterHash: saved.actor, GrantIncarnation: saved.incarnation, UntilMs: deadline}
	compact := string(saved.approval)
	created := len(saved.approval) == 0
	if created {
		if len(snapshot.proof) == 0 || !bytes.Equal(saved.proof, snapshot.proof) || identity.Hash(saved.proof) != saved.receiptHash {
			return zero, enrollment.ErrDenied
		}
		compact, err = policy.IssueSupportArchiveApproval(command, operator, s.kid, s.key, current())
		if err != nil {
			return zero, enrollment.ErrDenied
		}
	} else if len(saved.proof) != 0 {
		return zero, enrollment.ErrDenied
	}
	claims, err := policy.VerifySupportArchiveApproval(compact, command, operator, s.roots, current())
	if err != nil {
		return zero, enrollment.ErrDenied
	}
	view := ArchiveConfigurationView{identity.Hash([]byte(compact)), claims.ApprovedAtMs, claims.ExpiresAtMs}
	if !created && (view.ApprovalHash != saved.approvalHash || view.ApprovedAtMs != saved.approved || view.ExpiresAtMs != saved.approvalUntil) {
		return zero, enrollment.ErrDenied
	}
	if created {
		if _, err = tx.ExecContext(step, `INSERT INTO public.managed_support_archive_approvals(command_id,approval,approval_hash,approved_at_ms,expires_at_ms) VALUES($1,$2,$3,$4,$5)`, id, []byte(compact), view.ApprovalHash, view.ApprovedAtMs, view.ExpiresAtMs); err != nil {
			return zero, enrollment.ErrUnavailable
		}
		removed, e := tx.ExecContext(step, `DELETE FROM public.managed_support_archive_admission_proofs WHERE command_id=$1 AND receipt=$2`, id, saved.proof)
		if e != nil {
			return zero, enrollment.ErrUnavailable
		}
		n, e := removed.RowsAffected()
		if e != nil || n != 1 {
			return zero, enrollment.ErrUnavailable
		}
		var audited bool
		err = tx.QueryRowContext(step, `WITH a AS (INSERT INTO public.catalog_audit(actor,action,target,request_id,observed_at,before_hash,after_hash,outcome)
 VALUES($1,'support.archive.approve',$2,$3,$4,$5,$6,'allowed') RETURNING *) SELECT count(*)=1 AND COALESCE(bool_and(actor=$1 AND action='support.archive.approve'
 AND target=$2 AND request_id=$3 AND observed_at=$4 AND before_hash=$5 AND after_hash=$6 AND outcome='allowed'),false) FROM a`,
			saved.actor, command.TargetDevice, saved.requestID, view.ApprovedAtMs/1000, saved.receiptHash, view.ApprovalHash).Scan(&audited)
		if err != nil || !audited {
			return zero, enrollment.ErrUnavailable
		}
	}
	final, err := s.admission.authority(step, tx, v, current())
	if err != nil || final != authority || step.Err() != nil || current().UnixMilli() >= min(deadline, view.ExpiresAtMs) {
		return zero, enrollment.ErrDenied
	}
	if tx.Commit() != nil {
		return zero, enrollment.ErrUnavailable
	}
	epoch, err := s.admission.head(step)
	if err != nil || epoch != authority.epoch || step.Err() != nil || current().UnixMilli() >= min(deadline, view.ExpiresAtMs) {
		return zero, enrollment.ErrUnavailable
	}
	return view, nil
}
