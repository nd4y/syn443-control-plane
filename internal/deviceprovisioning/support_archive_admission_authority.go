package deviceprovisioning

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
)

func archiveCanonical(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return policy.Canonical(raw)
}

func archiveAdmissionOwner(ctx context.Context, tx *sql.Tx) error {
	var owner bool
	err := tx.QueryRowContext(ctx, `SELECT current_user=session_user AND EXISTS(SELECT 1 FROM pg_catalog.pg_database
  WHERE datname=current_database() AND pg_get_userbyid(datdba)=current_user) AND
  (SELECT count(*)=8 AND bool_and(pg_get_userbyid(relowner)=current_user AND relkind='r') FROM pg_catalog.pg_class WHERE oid IN
   (to_regclass('public.managed_support_archive_commands'),to_regclass('public.managed_support_archive_admissions'),
    to_regclass('public.managed_support_archive_admission_proofs'),to_regclass('public.managed_support_archive_incarnations'),
    to_regclass('public.managed_support_status_epoch'),to_regclass('public.managed_support_status_account_floors'),
    to_regclass('public.managed_support_status_device_floors'),to_regclass('public.catalog_audit')))`).Scan(&owner)
	if err != nil || !owner {
		return enrollment.ErrDenied
	}
	return nil
}

type archiveAdmissionAuthority struct {
	key, binding                     string
	epoch, floor, incarnation, until int64
}

// Shared identity floors, separate fixed archive grant. No status/reconnect
// permission can supply authority. Account/device/ACL/epoch precede explicit
// shared floor/incarnation locks, all before the command lock. Revalidation
// reuses these same rows; owner changes cannot race a plain snapshot read.
func (s *ArchiveOwnerAdmission) authority(ctx context.Context, tx *sql.Tx, v *verifiedArchiveAdmission, now time.Time) (archiveAdmissionAuthority, error) {
	var a archiveAdmissionAuthority
	var account, actualAccount, grant string
	var enabled, active, approved bool
	var accountUntil, aclUntil, accountFloor, deviceFloor int64
	if tx.QueryRowContext(ctx, `SELECT owner FROM public.identity_devices WHERE id=$1`, v.request.TargetDevice).Scan(&account) != nil {
		return a, enrollment.ErrDenied
	}
	if tx.QueryRowContext(ctx, `SELECT enabled,valid_until,grant_hash FROM public.identity_accounts WHERE owner=$1 FOR SHARE`, account).
		Scan(&enabled, &accountUntil, &grant) != nil || !enabled {
		return a, enrollment.ErrDenied
	}
	if tx.QueryRowContext(ctx, `SELECT owner,jkt,active,approved FROM public.identity_devices WHERE id=$1 FOR SHARE`, v.request.TargetDevice).
		Scan(&actualAccount, &a.key, &active, &approved) != nil || actualAccount != account || !active || !approved {
		return a, enrollment.ErrDenied
	}
	if tx.QueryRowContext(ctx, `SELECT expires FROM public.catalog_acl WHERE actor=$1 AND action='support.archive.request'
  AND target_kind='device' AND target_id=$2 FOR SHARE`, v.actor, v.request.TargetDevice).Scan(&aclUntil) != nil {
		return a, enrollment.ErrDenied
	}
	if tx.QueryRowContext(ctx, `SELECT security_epoch FROM public.managed_support_status_epoch WHERE singleton FOR SHARE`).Scan(&a.epoch) != nil {
		return a, enrollment.ErrDenied
	}
	if tx.QueryRowContext(ctx, `SELECT a.floor,d.floor,i.incarnation FROM public.managed_support_status_account_floors a,
  public.managed_support_status_device_floors d,public.managed_support_archive_incarnations i
  WHERE a.owner=$1 AND d.device=$2 AND i.actor=$3 AND i.action='support.archive.request' AND i.target_kind='device' AND i.target_id=d.device FOR SHARE OF a,d,i`,
		account, v.request.TargetDevice, v.actor).Scan(&accountFloor, &deviceFloor, &a.incarnation) != nil {
		return a, enrollment.ErrDenied
	}
	epoch, err := s.head(ctx)
	if err != nil || ctx.Err() != nil || epoch != a.epoch || epoch < 1 || epoch > supportstatus.MaxInteger ||
		accountFloor < 1 || accountFloor > supportstatus.MaxInteger || deviceFloor < 1 || deviceFloor > supportstatus.MaxInteger ||
		a.incarnation < 1 || a.incarnation > supportstatus.MaxInteger || accountUntil < 1 || accountUntil > supportstatus.MaxInteger/1000 ||
		aclUntil < 1 || aclUntil > supportstatus.MaxInteger/1000 || !archiveAdmissionDigest(grant) || !archiveAdmissionDigest(a.key) {
		return a, enrollment.ErrDenied
	}
	a.binding = identity.Hash([]byte(a.key + "\x00" + grant))
	a.floor = max(accountFloor, deviceFloor)
	a.until = min(v.untilMs, accountUntil*1000, aclUntil*1000)
	if now.UnixMilli() < 1 || now.UnixMilli() >= a.until {
		return a, enrollment.ErrDenied
	}
	return a, nil
}

// PruneArchiveAdmissionProofs removes only expired encrypted original proofs.
// Immutable command and lineage survive. No scheduler, implicit cutoff or
// runtime role is added. It acquires no account/device/ACL/command locks.
func PruneArchiveAdmissionProofs(ctx context.Context, db *sql.DB, now time.Time, batch int) (int, error) {
	if ctx == nil || ctx.Err() != nil || db == nil || now.Before(time.UnixMilli(1)) || now.After(time.UnixMilli(supportstatus.MaxInteger)) ||
		!now.Equal(time.UnixMilli(now.UnixMilli())) || batch < 1 || batch > 64 {
		return 0, enrollment.ErrDenied
	}
	step, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tx, err := db.BeginTx(step, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return 0, enrollment.ErrUnavailable
	}
	defer tx.Rollback()
	if archiveAdmissionOwner(step, tx) != nil {
		return 0, enrollment.ErrDenied
	}
	var count int
	err = tx.QueryRowContext(step, `WITH selected AS (SELECT p.command_id FROM public.managed_support_archive_admission_proofs p
  JOIN public.managed_support_archive_admissions a ON a.command_id=p.command_id WHERE a.admission_until_ms<=$1
  ORDER BY a.admission_until_ms,p.command_id LIMIT $2 FOR UPDATE OF p SKIP LOCKED), removed AS (
  DELETE FROM public.managed_support_archive_admission_proofs p USING selected WHERE p.command_id=selected.command_id
  RETURNING p.command_id,translate(encode(sha256(p.receipt),'base64'),'+/=','-_') AS hash), audited AS (
  INSERT INTO public.catalog_audit(actor,action,target,request_id,observed_at,before_hash,after_hash,outcome)
  SELECT '','support.archive.proof.purge',command_id,command_id,$1::bigint/1000,hash,'','allowed' FROM removed RETURNING *)
  SELECT CASE WHEN (SELECT count(*) FROM selected)=(SELECT count(*) FROM removed) AND (SELECT count(*) FROM removed)=count(*)
   AND NOT EXISTS(SELECT 1 FROM removed r LEFT JOIN audited a ON a.target=r.command_id AND a.request_id=r.command_id
    AND a.actor='' AND a.action='support.archive.proof.purge' AND a.observed_at=$1::bigint/1000 AND a.before_hash=r.hash
    AND a.after_hash='' AND a.outcome='allowed' WHERE a.request_id IS NULL) THEN count(*) ELSE -1 END FROM audited`, now.UnixMilli(), batch).Scan(&count)
	if err != nil || count < 0 || count > batch || step.Err() != nil {
		return 0, enrollment.ErrUnavailable
	}
	if tx.Commit() != nil {
		return 0, enrollment.ErrUnavailable
	}
	return count, nil
}

func archiveAdmissionDigest(value string) bool {
	raw, err := base64.RawURLEncoding.Strict().DecodeString(value)
	return err == nil && len(raw) == 32 && base64.RawURLEncoding.EncodeToString(raw) == value
}
