package deviceprovisioning

import (
	"bytes"
	"context"
	"database/sql"
	_ "embed"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/nd4y/syn443-control-plane/internal/supportarchive"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusauthority"
)

// ArchiveControlSchema is an explicit owner prerequisite after admission
// storage. No constructor, startup or ordinary migration installs it.
//
//go:embed support_archive_control.sql
var ArchiveControlSchema string

type sqlArchiveOperator struct {
	store *enrollment.Store
	head  supportstatusauthority.EpochHead
}

var _ ArchiveOperatorBackend = (*sqlArchiveOperator)(nil)

func (*sqlArchiveOperator) String() string     { return "ArchiveSQLControl([redacted])" }
func (s *sqlArchiveOperator) GoString() string { return s.String() }

// NewSupportArchiveOperator uses only Control's existing restricted Store and
// caller-owned transaction. The Store opens the exact purpose-bound receipt;
// it does not supply an owner connection, a signer or runtime installation.
func NewSupportArchiveOperator(store *enrollment.Store, head supportstatusauthority.EpochHead) (ArchiveOperatorBackend, error) {
	if store == nil || store.DB == nil || head == nil {
		return nil, enrollment.ErrDenied
	}
	return &sqlArchiveOperator{store: store, head: head}, nil
}

func (s *sqlArchiveOperator) Epoch(ctx context.Context) (int64, error) {
	if s == nil || s.head == nil || ctx == nil || ctx.Err() != nil {
		return 0, enrollment.ErrDenied
	}
	bounded, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	epoch, err := s.head(bounded)
	if err != nil || bounded.Err() != nil || epoch < 1 || epoch > supportstatus.MaxInteger {
		return 0, enrollment.ErrUnavailable
	}
	return epoch, nil
}

func validArchiveOperatorScope(v ArchiveOperatorScope) bool {
	return archiveAdmissionDigest(v.Actor) && configurationRequestID.MatchString(v.RequestID) && supportStatusAdmissionDevice.MatchString(v.Device) &&
		v.CommandID == archiveCommandID(v.Actor, v.RequestID) && archiveAdmissionDigest(v.PayloadHash) && archiveAdmissionDigest(v.BodyHash) &&
		v.TTLSeconds >= supportarchive.MinTTLSeconds && v.TTLSeconds <= supportarchive.MaxTTLSeconds &&
		v.AcceptedAtMs > 0 && v.AcceptedAtMs <= supportstatus.MaxInteger-900000 && v.AcceptedAtMs%1000 == 0 &&
		v.ObservedAtMs >= v.AcceptedAtMs && v.ObservedAtMs <= supportstatus.MaxInteger-900000 &&
		v.ObservedAtMs < v.PrincipalUntilMs && v.PrincipalUntilMs <= v.AcceptedAtMs+180000 &&
		v.SecurityEpoch >= 1 && v.SecurityEpoch <= supportstatus.MaxInteger
}

func archiveControlRole(ctx context.Context, tx *sql.Tx) error {
	if tx == nil || ctx == nil || ctx.Err() != nil {
		return enrollment.ErrDenied
	}
	var valid bool
	if err := tx.QueryRowContext(ctx, `SELECT current_user='syn443_control_api' AND session_user='syn443_control_api'`).Scan(&valid); err != nil {
		return enrollment.ErrUnavailable
	}
	if !valid {
		return enrollment.ErrDenied
	}
	return nil
}

func (s *sqlArchiveOperator) Request(ctx context.Context, tx *sql.Tx, scope ArchiveOperatorScope, sealed []byte) (ArchiveOperatorView, error) {
	zero := ArchiveOperatorView{}
	started := time.Now()
	current := func() time.Time { return time.UnixMilli(scope.ObservedAtMs).Add(time.Since(started)) }
	if s == nil || s.store == nil || !validArchiveOperatorScope(scope) || len(sealed) < 29 || len(sealed) > maxSealedStatusAdmission {
		return zero, enrollment.ErrDenied
	}
	if err := archiveControlRole(ctx, tx); err != nil {
		return zero, err
	}
	sealed = bytes.Clone(sealed)
	defer clear(sealed)
	raw, err := s.store.Open(sealed, archiveAdmissionAAD(scope.CommandID))
	defer clear(raw)
	if err != nil || len(raw) == 0 || len(raw) > maxSealedStatusAdmission-28 {
		return zero, enrollment.ErrDenied
	}
	var original invitation.Receipt
	if identity.DecodeConfiguration(raw, &original) != nil {
		return zero, enrollment.ErrDenied
	}
	defer clear(original.Body)
	var envelope invitation.Envelope
	if original.AcceptedAt != scope.AcceptedAtMs/1000 || len(original.Body) > maxSupportStatusOperatorBody ||
		identity.Hash(original.Body) != scope.BodyHash || identity.DecodeConfiguration(original.Body, &envelope) != nil ||
		envelope.Version != 1 || envelope.Action != supportarchive.RequestGrant || envelope.RequestID != scope.RequestID || identity.Hash(envelope.Payload) != scope.PayloadHash {
		return zero, enrollment.ErrDenied
	}
	canonical, err := policy.Canonical(original.Body)
	request, requestErr := supportarchive.DecodeRequest(envelope.Payload)
	if err != nil || !bytes.Equal(canonical, original.Body) || requestErr != nil || request.TargetDevice != scope.Device || request.TTLSeconds != scope.TTLSeconds {
		return zero, enrollment.ErrDenied
	}
	// Only the verified Control boundary supplies scope. AEAD ties this exact
	// body to that scope, not a new OIDC claim; CONFIG independently reopens and
	// verifies the retained original before any approval or device permit.
	epoch, err := s.Epoch(ctx)
	if err != nil {
		return zero, err
	}
	if epoch != scope.SecurityEpoch {
		return zero, enrollment.ErrDenied
	}
	var view ArchiveOperatorView
	err = tx.QueryRowContext(ctx, `SELECT schema_version,action,target_device,command_id,state,requested_at_ms,expires_at_ms,response_until_ms
	 FROM public.managed_support_archive_control_admit($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`, scope.Actor, scope.RequestID, scope.Device, scope.PayloadHash, scope.BodyHash,
		scope.TTLSeconds, scope.AcceptedAtMs, scope.PrincipalUntilMs, sealed, []byte(envelope.Payload), scope.SecurityEpoch, current().UnixMilli()).
		Scan(&view.SchemaVersion, &view.Action, &view.TargetDevice, &view.CommandID, &view.State, &view.RequestedAtMs, &view.ExpiresAtMs, &view.untilMs)
	if err != nil {
		return zero, supportStatusAdmissionError(err)
	}
	if !view.valid(scope, current().UnixMilli()) {
		return zero, enrollment.ErrDenied
	}
	return view, nil
}

func (s *sqlArchiveOperator) Revalidate(ctx context.Context, tx *sql.Tx, scope ArchiveOperatorScope, now time.Time) error {
	started := time.Now()
	if !validArchiveOperatorScope(scope) || now.Before(time.UnixMilli(scope.ObservedAtMs)) || now.After(time.UnixMilli(supportstatus.MaxInteger-900000)) {
		return enrollment.ErrDenied
	}
	if err := archiveControlRole(ctx, tx); err != nil {
		return err
	}
	epoch, err := s.Epoch(ctx)
	if err != nil {
		return err
	}
	if epoch != scope.SecurityEpoch {
		return enrollment.ErrDenied
	}
	var valid bool
	err = tx.QueryRowContext(ctx, `SELECT public.managed_support_archive_control_revalidate($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
		scope.Actor, scope.RequestID, scope.Device, scope.PayloadHash, scope.BodyHash, scope.TTLSeconds, scope.AcceptedAtMs, scope.PrincipalUntilMs, scope.SecurityEpoch, now.Add(time.Since(started)).UnixMilli()).Scan(&valid)
	if err != nil {
		return supportStatusAdmissionError(err)
	}
	if !valid {
		return enrollment.ErrDenied
	}
	return nil
}
