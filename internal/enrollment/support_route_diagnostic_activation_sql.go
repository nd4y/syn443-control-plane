package enrollment

import (
	"context"
	"crypto/ecdsa"
	"database/sql"
	_ "embed"
	"strconv"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/supportdiagnostic/contract"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusauthority"
)

// RouteDiagnosticActivationReadSchema is installed only by the explicit owner
// upgrade after the account/device/activation and status-floor dependencies.
// It is deliberately absent from enrollment.Schema and enrollment.Roles.
//
//go:embed support_route_diagnostic_activation_read.sql
var RouteDiagnosticActivationReadSchema string

// RouteDiagnosticActivationClock is an independently owned trusted wall clock.
// It must honor ctx and must not acquire shared authority/identity_clock row
// locks. This component checks the existing durable floor using read-only SQL.
type RouteDiagnosticActivationClock func(context.Context) (time.Time, error)

type StoredRouteDiagnosticActivationVerifier struct {
	store    *Store
	head     supportstatusauthority.EpochHead
	clock    RouteDiagnosticActivationClock
	verifier *RouteDiagnosticActivationVerifier
}

func (*StoredRouteDiagnosticActivationVerifier) String() string {
	return "StoredRouteActivationVerifier([redacted])"
}
func (v *StoredRouteDiagnosticActivationVerifier) GoString() string { return v.String() }

// NewStoredRouteDiagnosticActivationVerifier binds existing enrollment-owned
// crypto and one exact read-only SQL entry. It creates no listener or worker,
// takes no signing key, and grants/installs nothing. Head/clock readers must
// cancel without holding locks needed by their caller's CONFIG/POLICY tx.
func NewStoredRouteDiagnosticActivationVerifier(ctx context.Context, store *Store, head supportstatusauthority.EpochHead, clock RouteDiagnosticActivationClock,
	roots map[string]*ecdsa.PublicKey) (*StoredRouteDiagnosticActivationVerifier, error) {
	if ctx == nil || store == nil || store.DB == nil || store.box == nil || store.telemetryOnly || store.box.NonceSize() != 12 || store.box.Overhead() != 16 || head == nil || clock == nil {
		return nil, ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	var allowed bool
	err := store.DB.QueryRowContext(ctx, `SELECT current_user=session_user AND r.rolname='syn443_identity_api'
  AND NOT(r.rolsuper OR r.rolinherit OR r.rolbypassrls OR r.rolcreatedb OR r.rolcreaterole)
  AND NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid)
  AND EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace JOIN pg_database d ON d.datname=current_database()
   WHERE p.oid=to_regprocedure('public.managed_support_route_activation_read(text,text,bigint,bigint,bigint)') AND n.nspname='public' AND p.prosecdef
    AND p.proowner=d.datdba AND has_function_privilege(current_user,p.oid,'EXECUTE')
    AND EXISTS(SELECT 1 FROM unnest(p.proconfig) AS settings(value) WHERE replace(value,' ','')='search_path=pg_catalog,pg_temp'))
  AND NOT EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='public' AND p.proname='managed_support_route_activation_read'
   AND p.oid<>to_regprocedure('public.managed_support_route_activation_read(text,text,bigint,bigint,bigint)') AND has_function_privilege(current_user,p.oid,'EXECUTE'))
  AND NOT EXISTS(SELECT 1 FROM(VALUES('managed_support_status_epoch'),('managed_support_status_account_floors'),('managed_support_status_device_floors')) t(name)
   WHERE has_table_privilege(current_user,'public.'||t.name,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
    OR has_any_column_privilege(current_user,'public.'||t.name,'SELECT,INSERT,UPDATE,REFERENCES'))
 FROM pg_roles r WHERE r.rolname=session_user`).Scan(&allowed)
	if err != nil || !allowed {
		return nil, ErrDenied
	}
	// Freeze the DB/AEAD references rather than retaining the caller's mutable
	// Store fields. AEAD is the existing enrollment key owner, never exported.
	v := &StoredRouteDiagnosticActivationVerifier{store: &Store{DB: store.DB, box: store.box}, head: head, clock: clock}
	v.verifier, err = NewRouteDiagnosticActivationVerifier(v.read, v.open, roots)
	if err != nil {
		return nil, ErrDenied
	}
	if _, err = v.now(ctx); err != nil {
		return nil, ErrDenied
	}
	if _, err = v.epoch(ctx); err != nil {
		return nil, ErrDenied
	}
	return v, nil
}
func (v *StoredRouteDiagnosticActivationVerifier) now(ctx context.Context) (time.Time, error) {
	if v == nil || v.clock == nil || ctx == nil || ctx.Err() != nil {
		return time.Time{}, ErrDenied
	}
	at, err := v.clock(ctx)
	if err != nil || ctx.Err() != nil || at.Before(time.UnixMilli(1)) || at.After(time.UnixMilli(contract.MaxInteger-900000)) {
		return time.Time{}, ErrUnavailable
	}
	return at, nil
}
func (v *StoredRouteDiagnosticActivationVerifier) epoch(ctx context.Context) (int64, error) {
	if v == nil || v.head == nil || ctx == nil || ctx.Err() != nil {
		return 0, ErrDenied
	}
	value, err := v.head(ctx)
	if err != nil || ctx.Err() != nil || value < 1 || value > contract.MaxInteger {
		return 0, ErrUnavailable
	}
	return value, nil
}
func (v *StoredRouteDiagnosticActivationVerifier) read(ctx context.Context, ref RouteDiagnosticPublicationRef) (RouteDiagnosticPublication, error) {
	var p RouteDiagnosticPublication
	if v == nil || v.store == nil || ctx == nil || ctx.Err() != nil {
		return p, ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	epoch, err := v.epoch(ctx)
	if err != nil {
		return p, err
	}
	tx, err := v.store.DB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return p, ErrUnavailable
	}
	defer tx.Rollback()
	anchor, err := v.now(ctx)
	if err != nil {
		return p, err
	}
	// SET LOCAL is transaction-scoped and cannot contaminate pooled sessions.
	// Context cancellation additionally bounds pool/BEGIN wait and row transfer.
	if _, err = tx.ExecContext(ctx, `SET LOCAL statement_timeout='1250ms'`); err != nil {
		return p, ErrUnavailable
	}
	err = tx.QueryRowContext(ctx, `SELECT device,key_thumbprint,revision,ciphertext,grant_hash,publication_grant_hash,
 account_enabled,device_active,device_approved,account_until_ms,security_epoch,revocation_floor,envelope_hash,outcome,
 activation_revision,active_revision,generation,activated_at_ms,offline_until_ms
 FROM public.managed_support_route_activation_read($1,$2,$3,$4,$5)`, ref.TargetDevice, ref.KeyThumbprint, ref.Revision, epoch, anchor.UnixMilli()).
		Scan(&p.Reference.TargetDevice, &p.Reference.KeyThumbprint, &p.Reference.Revision, &p.Ciphertext, &p.GrantHash, &p.PublicationGrantHash,
			&p.AccountEnabled, &p.DeviceActive, &p.DeviceApproved, &p.AccountUntilMs, &p.SecurityEpoch, &p.RevocationFloor, &p.EnvelopeHash, &p.Outcome,
			&p.ActivationRevision, &p.ActiveRevision, &p.Generation, &p.ActivatedAtMs, &p.OfflineUntilMs)
	if err != nil {
		clear(p.Ciphertext)
		return RouteDiagnosticPublication{}, supportStatusDeviceSQLError(err)
	}
	if p.Reference != ref || p.SecurityEpoch != epoch || len(p.Ciphertext) < 29 || len(p.Ciphertext) > MaxRouteDiagnosticPublicationCiphertext {
		clear(p.Ciphertext)
		return RouteDiagnosticPublication{}, ErrDenied
	}
	again, err := v.epoch(ctx)
	if err != nil || again != epoch || ctx.Err() != nil {
		clear(p.Ciphertext)
		return RouteDiagnosticPublication{}, ErrUnavailable
	}
	if err = tx.Commit(); err != nil {
		clear(p.Ciphertext)
		return RouteDiagnosticPublication{}, ErrUnavailable
	}
	again, err = v.epoch(ctx)
	if err != nil || again != epoch || ctx.Err() != nil {
		clear(p.Ciphertext)
		return RouteDiagnosticPublication{}, ErrUnavailable
	}
	return p, nil
}
func (v *StoredRouteDiagnosticActivationVerifier) open(ctx context.Context, ref RouteDiagnosticPublicationRef, ciphertext []byte) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || len(ciphertext) < 29 || len(ciphertext) > MaxRouteDiagnosticPublicationCiphertext {
		return nil, ErrDenied
	}
	plain, err := v.store.Open(ciphertext, "publication/v1/"+ref.TargetDevice+"/"+strconv.FormatInt(ref.Revision, 10))
	if err != nil || ctx.Err() != nil {
		clear(plain)
		return nil, ErrUnavailable
	}
	return plain, nil
}

// at is the channel's trusted sample, not request input. This adapter takes
// its own newer sample and checks the independent head again after crypto.
func (v *StoredRouteDiagnosticActivationVerifier) VerifyRouteDiagnosticActivation(ctx context.Context, e RouteDiagnosticActivationEvidence, at time.Time) (contract.LiveBinding, error) {
	zero := contract.LiveBinding{}
	if v == nil || v.verifier == nil || ctx == nil || at.Before(time.UnixMilli(1)) || at.After(time.UnixMilli(contract.MaxInteger-900000)) {
		return zero, ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	started := time.Now()
	now, err := v.now(ctx)
	if err != nil || now.Before(at) {
		return zero, ErrUnavailable
	}
	result, err := v.verifier.VerifyRouteDiagnosticActivation(ctx, e, now)
	if err != nil {
		return zero, err
	}
	settled, err := v.now(ctx)
	if err != nil || settled.Before(now) || settled.UnixMilli() >= result.UntilMs {
		return zero, ErrUnavailable
	}
	epoch, err := v.epoch(ctx)
	if err != nil || epoch != e.Authority.SecurityEpoch || now.Add(time.Since(started)).UnixMilli() >= result.UntilMs || ctx.Err() != nil {
		return zero, ErrUnavailable
	}
	return result, nil
}

// CONTROL's purpose learns only count/cutoff. It still uses this enrollment
// owner's newer clock, durable read floor and fresh external epoch, never a
// wire timestamp or the caller's decryption key. Known verification is unchanged.
func (v *StoredRouteDiagnosticActivationVerifier) InspectRouteDiagnosticActivation(ctx context.Context, e RouteDiagnosticActivationInspectionEvidence, at time.Time) (contract.LiveBinding, error) {
	zero := contract.LiveBinding{}
	if v == nil || v.verifier == nil || ctx == nil || at.Before(time.UnixMilli(1)) || at.After(time.UnixMilli(contract.MaxInteger-900000)) {
		return zero, ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	started := time.Now()
	now, err := v.now(ctx)
	if err != nil || now.Before(at) {
		return zero, ErrUnavailable
	}
	result, err := v.verifier.InspectRouteDiagnosticActivation(ctx, e, now)
	if err != nil {
		return zero, err
	}
	cutoff := min(result.UntilMs, e.Command.ExpiresAtMs)
	settled, err := v.now(ctx)
	if err != nil || settled.Before(now) || settled.UnixMilli() >= cutoff {
		return zero, ErrUnavailable
	}
	epoch, err := v.epoch(ctx)
	if err != nil || epoch != e.Authority.SecurityEpoch || now.Add(time.Since(started)).UnixMilli() >= cutoff || ctx.Err() != nil {
		return zero, ErrUnavailable
	}
	return result, nil
}
