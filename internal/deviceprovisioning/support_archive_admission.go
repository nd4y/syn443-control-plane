package deviceprovisioning

import (
	"bytes"
	"context"
	"database/sql"
	_ "embed"
	"errors"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/nd4y/syn443-control-plane/internal/supportarchive"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusauthority"
)

// ArchiveAdmissionSchema is an explicit owner prerequisite, never installed by
// a constructor, API, worker or ordinary startup. It grants no runtime access.
//
//go:embed support_archive_admission_schema.sql
var ArchiveAdmissionSchema string

// ArchiveOwnerAdmission is a closed owner tool prerequisite, not a Control API
// backend. A real original OIDC/DPoP/MFA receipt is required even for its owner.
type ArchiveOwnerAdmission struct {
	store       *enrollment.Store
	verifier    invitation.Verifier
	origin, acr string
	head        supportstatusauthority.EpochHead
}

func (*ArchiveOwnerAdmission) String() string   { return "ArchiveOwnerAdmission([redacted])" }
func (*ArchiveOwnerAdmission) GoString() string { return "ArchiveOwnerAdmission([redacted])" }

func NewArchiveOwnerAdmission(store *enrollment.Store, verifier invitation.Verifier, origin, acr string, head supportstatusauthority.EpochHead) (*ArchiveOwnerAdmission, error) {
	if store == nil || store.DB == nil || verifier == nil || origin == "" || acr == "" || head == nil {
		return nil, enrollment.ErrDenied
	}
	return &ArchiveOwnerAdmission{store, verifier, origin, acr, head}, nil
}

func archiveAdmissionAAD(id string) string { return "support-archive/admission/v1/" + id }
func archiveCommandID(actor, request string) string {
	return identity.Hash([]byte(supportarchive.RequestGrant + "\x00" + actor + "\x00" + request))
}

// Private typed authority can only be constructed by the original receipt
// verifier below. No bool, caller grant or parsed wire claim supplies it.
type verifiedArchiveAdmission struct {
	actor, requestID, id, bodyHash, sealedHash string
	input, sealed                              []byte
	request                                    supportarchive.Request
	acceptedMs, untilMs                        int64
}

func (verifiedArchiveAdmission) String() string   { return "VerifiedArchiveAdmission([redacted])" }
func (verifiedArchiveAdmission) GoString() string { return "VerifiedArchiveAdmission([redacted])" }
func (v *verifiedArchiveAdmission) clear()        { clear(v.input); clear(v.sealed) }

func (s *ArchiveOwnerAdmission) verify(ctx context.Context, id string, protected []byte, now time.Time) (*verifiedArchiveAdmission, error) {
	if s == nil {
		return nil, enrollment.ErrDenied
	}
	return verifyArchiveAdmission(ctx, s.store, s.verifier, s.origin, s.acr, id, protected, now)
}

// Original verification has no owner SQL dependency. Both owner tools and the
// restricted CONFIG reader reopen the same first purpose-bound bytes here.
func verifyArchiveAdmission(ctx context.Context, store *enrollment.Store, verifier invitation.Verifier,
	origin, acr, id string, protected []byte, now time.Time) (*verifiedArchiveAdmission, error) {
	if store == nil || verifier == nil || ctx == nil || ctx.Err() != nil || len(id) != 43 || len(protected) < 29 || len(protected) > maxSealedStatusAdmission ||
		now.Before(time.UnixMilli(1)) || now.After(time.UnixMilli(supportstatus.MaxInteger-900000)) {
		return nil, enrollment.ErrDenied
	}
	sealed := bytes.Clone(protected)
	keep := false
	defer func() {
		if !keep {
			clear(sealed)
		}
	}()
	raw, err := store.Open(sealed, archiveAdmissionAAD(id))
	if err != nil {
		return nil, enrollment.ErrDenied
	}
	defer clear(raw)
	var original invitation.Receipt
	if identity.DecodeConfiguration(raw, &original) != nil {
		return nil, enrollment.ErrDenied
	}
	defer clear(original.Body)
	var envelope invitation.Envelope
	if len(original.Body) == 0 || len(original.Body) > maxSupportStatusOperatorBody || original.URI != origin+"/v1/control/action" ||
		original.AcceptedAt < 1 || original.AcceptedAt > now.Unix() || original.AcceptedAt <= now.Unix()-180 ||
		len(original.Token) < 24 || len(original.Token) > 16384 || identity.DecodeConfiguration(original.Body, &envelope) != nil ||
		envelope.Version != 1 || envelope.Action != supportarchive.RequestGrant || !configurationRequestID.MatchString(envelope.RequestID) {
		return nil, enrollment.ErrDenied
	}
	canonical, err := policy.Canonical(original.Body)
	if err != nil || !bytes.Equal(canonical, original.Body) {
		return nil, enrollment.ErrDenied
	}
	request, err := supportarchive.DecodeRequest(envelope.Payload)
	if err != nil {
		return nil, enrollment.ErrDenied
	}
	actor, _, until, err := verifyConfigurationReceiptPrincipal(ctx, verifier, original, envelope, acr, now, true)
	if err != nil || archiveCommandID(actor, envelope.RequestID) != id || until < 1 || until > supportstatus.MaxInteger/1000 ||
		original.AcceptedAt > supportstatus.MaxInteger/1000 {
		return nil, enrollment.ErrDenied
	}
	keep = true
	return &verifiedArchiveAdmission{actor: actor, requestID: envelope.RequestID, id: id, bodyHash: identity.Hash(original.Body), sealedHash: identity.Hash(sealed),
		input: bytes.Clone(envelope.Payload), sealed: sealed, request: request, acceptedMs: original.AcceptedAt * 1000, untilMs: until * 1000}, nil
}

// ArchiveAdmissionView is owner-internal. It has no proof, token, requester or
// grant incarnation and grants no signing, delivery, capture or upload right.
type ArchiveAdmissionView struct {
	Command          supportarchive.Command
	AdmissionUntilMs int64
}

func (ArchiveAdmissionView) String() string   { return "ArchiveAdmissionView([redacted])" }
func (ArchiveAdmissionView) GoString() string { return "ArchiveAdmissionView([redacted])" }

// Admit retains the first verified canonical body and its first sealed receipt.
// A fresh signature over the same body can retry; it cannot replace the first
// ciphertext, incarnation, command timestamp or proof deadline.
func (s *ArchiveOwnerAdmission) Admit(ctx context.Context, id string, protected []byte, now time.Time) (ArchiveAdmissionView, error) {
	zero := ArchiveAdmissionView{}
	if s == nil || s.store == nil || s.store.DB == nil || s.verifier == nil || s.head == nil || ctx == nil || ctx.Err() != nil ||
		now.Before(time.UnixMilli(1)) || now.After(time.UnixMilli(supportstatus.MaxInteger-900000)) {
		return zero, enrollment.ErrDenied
	}
	step, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	started := time.Now()
	current := func() time.Time { return now.Add(time.Since(started)) }
	v, err := s.verify(step, id, protected, current())
	if err != nil {
		return zero, err
	}
	defer v.clear()
	tx, err := s.store.DB.BeginTx(step, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return zero, enrollment.ErrUnavailable
	}
	defer tx.Rollback()
	if archiveAdmissionOwner(step, tx) != nil {
		return zero, enrollment.ErrDenied
	}
	authority, err := s.authority(step, tx, v, current())
	if err != nil {
		return zero, err
	}
	if _, err = tx.ExecContext(step, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "support-archive/device/"+v.request.TargetDevice); err != nil {
		return zero, enrollment.ErrUnavailable
	}
	if _, err = tx.ExecContext(step, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "support-archive/"+id); err != nil {
		return zero, enrollment.ErrUnavailable
	}
	authority, err = s.authority(step, tx, v, current())
	if err != nil {
		return zero, err
	}
	var stored, input []byte
	var actor, requestID, inputHash, requestHash, bodyHash string
	var incarnation, accepted, deadline int64
	err = tx.QueryRowContext(step, `SELECT c.command,c.input,c.requested_by,c.request_id,c.input_hash,c.request_hash,c.request_grant_incarnation,
  a.body_hash,a.admitted_at_ms,a.admission_until_ms FROM public.managed_support_archive_commands c
  JOIN public.managed_support_archive_admissions a ON a.command_id=c.id WHERE c.id=$1 FOR UPDATE OF c`, id).
		Scan(&stored, &input, &actor, &requestID, &inputHash, &requestHash, &incarnation, &bodyHash, &accepted, &deadline)
	defer clear(input)
	exists := err == nil
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return zero, enrollment.ErrUnavailable
	}
	var command supportarchive.Command
	if exists {
		command, err = supportarchive.DecodeCommand(stored)
		hash, hashErr := supportarchive.CommandHash(command)
		exact, canonicalErr := policy.Canonical(stored)
		if err != nil || hashErr != nil || canonicalErr != nil || !bytes.Equal(exact, stored) || hash != requestHash ||
			actor != v.actor || requestID != v.requestID || command.CommandID != id || bodyHash != v.bodyHash ||
			inputHash != identity.Hash(v.input) || !bytes.Equal(input, v.input) {
			return zero, enrollment.ErrConflict
		}
		if supportarchive.ValidateCommandForRequest(command, v.request) != nil || incarnation != authority.incarnation ||
			command.TargetDevice != v.request.TargetDevice || command.KeyThumbprint != authority.key || command.AuthorizationBinding != authority.binding ||
			command.SecurityEpoch != authority.epoch || command.RevocationFloor != authority.floor || current().UnixMilli() >= command.ExpiresAtMs {
			return zero, enrollment.ErrDenied
		}
	} else {
		at := current().UnixMilli()
		if authority.until-at < 60000 {
			return zero, enrollment.ErrDenied
		}
		var pending bool
		err = tx.QueryRowContext(step, `SELECT EXISTS(SELECT 1 FROM public.managed_support_archive_commands c
 JOIN public.managed_support_archive_admissions a ON a.command_id=c.id
 JOIN public.catalog_acl acl ON acl.actor=c.requested_by AND acl.action='support.archive.request'
  AND acl.target_kind='device' AND acl.target_id=c.device
 JOIN public.managed_support_archive_incarnations i ON i.actor=acl.actor AND i.action=acl.action
  AND i.target_kind=acl.target_kind AND i.target_id=acl.target_id AND i.incarnation=c.request_grant_incarnation
 WHERE c.device=$1 AND c.expires_at_ms>$2 AND a.admission_until_ms>$2 AND acl.expires>$2/1000
  AND convert_from(c.command,'UTF8')::jsonb->>'securityEpoch'=$3::bigint::text
  AND convert_from(c.command,'UTF8')::jsonb->>'revocationFloor'=$4::bigint::text
  AND convert_from(c.command,'UTF8')::jsonb->>'authorizationBinding'=$5)`, v.request.TargetDevice,
			at, authority.epoch, authority.floor, authority.binding).Scan(&pending)
		if err != nil {
			return zero, enrollment.ErrUnavailable
		}
		if pending {
			return zero, enrollment.ErrConflict
		}
		command = supportarchive.Command{SchemaVersion: 1, Action: supportarchive.UploadAction, CommandID: id, TargetDevice: v.request.TargetDevice,
			KeyThumbprint: authority.key, AuthorizationBinding: authority.binding, SecurityEpoch: authority.epoch, RevocationFloor: authority.floor,
			RequestedAtMs: at, ExpiresAtMs: at + int64(v.request.TTLSeconds)*1000}
		stored, err = archiveCanonical(command)
		if err != nil {
			return zero, enrollment.ErrDenied
		}
		requestHash, err = supportarchive.CommandHash(command)
		if err != nil {
			return zero, enrollment.ErrDenied
		}
		incarnation = authority.incarnation
		accepted = v.acceptedMs
		deadline = min(v.untilMs, authority.until, accepted+180000, command.ExpiresAtMs)
		if deadline <= at {
			return zero, enrollment.ErrDenied
		}
		_, err = tx.ExecContext(step, `INSERT INTO public.managed_support_archive_commands
   (id,device,requested_by,request_id,input,input_hash,command,request_hash,request_grant_incarnation,requested_at_ms,expires_at_ms)
   VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`, id, command.TargetDevice, v.actor, v.requestID, v.input, identity.Hash(v.input), stored, requestHash, incarnation, command.RequestedAtMs, command.ExpiresAtMs)
		if err != nil {
			return zero, enrollment.ErrUnavailable
		}
		if _, err = tx.ExecContext(step, `INSERT INTO public.managed_support_archive_admissions
   (command_id,body_hash,receipt_hash,admitted_at_ms,admission_until_ms) VALUES($1,$2,$3,$4,$5)`, id, v.bodyHash, v.sealedHash, accepted, deadline); err != nil {
			return zero, enrollment.ErrUnavailable
		}
		if _, err = tx.ExecContext(step, `INSERT INTO public.managed_support_archive_admission_proofs VALUES($1,$2)`, id, v.sealed); err != nil {
			return zero, enrollment.ErrUnavailable
		}
	}
	// Even a trigger which silently drops or rewrites audit is a failed write.
	at := current().Unix()
	var audited bool
	err = tx.QueryRowContext(step, `WITH a AS (INSERT INTO public.catalog_audit(actor,action,target,request_id,observed_at,before_hash,after_hash,outcome)
  VALUES($1,'support.archive.request',$2,$3,$4,'',$5,'allowed') RETURNING *)
  SELECT count(*)=1 AND COALESCE(bool_and(actor=$1 AND action='support.archive.request' AND target=$2 AND request_id=$3
   AND observed_at=$4 AND before_hash='' AND after_hash=$5 AND outcome='allowed'),false) FROM a`, v.actor, command.TargetDevice, v.requestID, at, id).Scan(&audited)
	if err != nil || !audited {
		return zero, enrollment.ErrUnavailable
	}
	final, err := s.authority(step, tx, v, current())
	if err != nil || final != authority || incarnation != final.incarnation || current().UnixMilli() >= min(v.untilMs, final.until, command.ExpiresAtMs) ||
		!exists && (current().UnixMilli() >= deadline || final.until-current().UnixMilli() < 60000) {
		return zero, enrollment.ErrDenied
	}
	if tx.Commit() != nil {
		return zero, enrollment.ErrUnavailable
	}
	epoch, err := s.head(step)
	if err != nil || epoch != authority.epoch || step.Err() != nil || current().UnixMilli() >= min(v.untilMs, authority.until, command.ExpiresAtMs) ||
		!exists && current().UnixMilli() >= deadline {
		return zero, enrollment.ErrUnavailable
	}
	return ArchiveAdmissionView{command, deadline}, nil
}
