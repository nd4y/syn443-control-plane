package enrollment

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"database/sql"
	"errors"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/nd4y/syn443-control-plane/internal/supportarchive"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusauthority"
)

type supportArchiveSQLDevice struct {
	head                     supportstatusauthority.EpochHead
	configRoots, policyRoots map[string]*ecdsa.PublicKey
	retention                time.Duration
}

var _ supportArchiveUploadBackend = (*supportArchiveSQLDevice)(nil)

func (*supportArchiveSQLDevice) String() string   { return "SupportArchiveSQLDevice([redacted])" }
func (*supportArchiveSQLDevice) GoString() string { return "SupportArchiveSQLDevice([redacted])" }

// InstallSupportArchive is an explicit pre-serve opt-in. Enrollment startup
// calls it only with both the private archive configuration and epoch source.
// It accepts only the existing restricted identity Store. Schema installation,
// an independently current external epoch source and both pinned trust domains
// remain deployment prerequisites, never inferred from a successful constructor.
func (a *API) InstallSupportArchive(head supportstatusauthority.EpochHead, configRoots map[string]*ecdsa.PublicKey,
	codec *supportarchive.CiphertextCodec, retention time.Duration) error {
	if a == nil || a.Store == nil || a.Store.DB == nil || a.Store.telemetryOnly || a.Clock == nil ||
		a.supportArchive != nil || head == nil || retention < 15*time.Minute || retention > archiveMaxRetention || retention%time.Millisecond != 0 {
		return ErrDenied
	}
	config, roots, err := policy.CopySupportArchiveRoots(configRoots, a.Roots)
	if err != nil {
		return ErrDenied
	}
	frozen, err := codec.Clone()
	if err != nil {
		return ErrDenied
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var restricted bool
	err = a.Store.DB.QueryRowContext(ctx, `SELECT current_user=session_user AND r.rolname='syn443_identity_api'
	 AND NOT(r.rolsuper OR r.rolinherit OR r.rolbypassrls OR r.rolcreatedb OR r.rolcreaterole)
	 AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_auth_members m WHERE m.member=r.oid)
	 FROM pg_catalog.pg_roles r WHERE r.rolname=session_user`).Scan(&restricted)
	if err != nil || !restricted {
		return ErrDenied
	}
	d := &supportArchiveSQLDevice{head: head, configRoots: config, policyRoots: roots, retention: retention}
	if _, err := d.currentEpoch(ctx); err != nil {
		return ErrDenied
	}
	a.supportArchive = &supportArchiveDevice{backend: d, codec: frozen, configRoots: config, policyRoots: roots, admission: newAdmission(2)}
	return nil
}

func (d *supportArchiveSQLDevice) currentEpoch(ctx context.Context) (int64, error) {
	if d == nil || d.head == nil || ctx == nil || ctx.Err() != nil {
		return 0, ErrDenied
	}
	bounded, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	value, err := d.head(bounded)
	if err != nil || bounded.Err() != nil || value < 1 || value > supportstatus.MaxInteger {
		return 0, ErrDenied
	}
	return value, nil
}

func (d *supportArchiveSQLDevice) epoch(ctx context.Context, expected int64) error {
	value, err := d.currentEpoch(ctx)
	if err != nil || value != expected {
		return ErrDenied
	}
	return nil
}

func (d *supportArchiveSQLDevice) scope(ctx context.Context, tx *sql.Tx, a DeviceAuthority, at time.Time) (int64, error) {
	if tx == nil || !a.Binding.Active || !idPattern.MatchString(a.Binding.Device) || !idPattern.MatchString(a.Binding.Session) ||
		!overlayDigest(a.Binding.Jkt) || !overlayDigest(a.GrantHash) || at.Before(time.UnixMilli(1)) ||
		at.After(time.UnixMilli(supportstatus.MaxInteger-int64(archiveMaxRetention/time.Millisecond))) ||
		a.AccountUntilMs < 1 || a.AccountUntilMs > supportstatus.MaxInteger || at.UnixMilli() >= a.AccountUntilMs {
		return 0, ErrDenied
	}
	return d.currentEpoch(ctx)
}

func (d *supportArchiveSQLDevice) sessionAuthority(ctx context.Context, tx *sql.Tx, a DeviceAuthority, at time.Time) (archiveSessionState, error) {
	started := time.Now()
	epoch, err := d.scope(ctx, tx, a, at)
	if err != nil {
		return archiveSessionState{}, err
	}
	state := archiveSessionState{epoch: epoch}
	err = tx.QueryRowContext(ctx, `SELECT revocation_floor,session_generation,until_ms
 FROM public.managed_support_archive_device_authority($1,$2,$3,$4,$5,$6,$7)`,
		a.Binding.Device, a.Binding.Jkt, a.GrantHash, a.Binding.Session, epoch, at.Add(time.Since(started)).UnixMilli(), d.retention.Milliseconds()).
		Scan(&state.floor, &state.generation, &state.untilMs)
	if err != nil {
		return archiveSessionState{}, supportStatusDeviceSQLError(err)
	}
	return state, nil
}

const archiveDeviceProjection = `command,request_hash,approval,approval_hash,approved_at_ms,approval_until_ms,
 permit,permit_hash,issued_at_ms,permit_until_ms,requester_hash,grant_incarnation,operator_until_ms,authority_until_ms,
 wire_receipt,confirmation,retention_end_ms`

func (d *supportArchiveSQLDevice) read(row *sql.Row, a DeviceAuthority, id string, epoch int64, current func() time.Time) (archiveUploadAuthority, error) {
	var out archiveUploadAuthority
	var raw, approval, permit, receipt, confirmation []byte
	var requestHash, approvalHash, permitHash string
	var approvedAt, approvalUntil, issuedAt, permitUntil, authorityUntil int64
	if err := row.Scan(&raw, &requestHash, &approval, &approvalHash, &approvedAt, &approvalUntil, &permit, &permitHash,
		&issuedAt, &permitUntil, &out.operator.RequesterHash, &out.operator.GrantIncarnation, &out.operator.UntilMs,
		&authorityUntil, &receipt, &confirmation, &out.retentionEnd); err != nil {
		return out, err
	}
	defer clear(approval)
	command, err := supportarchive.DecodeCommand(raw)
	hash, hashErr := supportarchive.CommandHash(command)
	if err != nil || hashErr != nil || requestHash != hash || identity.Hash(raw) != hash ||
		(id != "" && command.CommandID != id) || command.TargetDevice != a.Binding.Device || command.KeyThumbprint != a.Binding.Jkt ||
		command.AuthorizationBinding != identity.Hash([]byte(a.Binding.Jkt+"\x00"+a.GrantHash)) || command.SecurityEpoch != epoch ||
		len(approval) > supportarchive.MaxSignedBytes || len(permit) > supportarchive.MaxSignedBytes ||
		approvalHash != identity.Hash(approval) || permitHash != identity.Hash(permit) ||
		authorityUntil < 1 || authorityUntil > supportstatus.MaxInteger || current().UnixMilli() >= authorityUntil ||
		out.retentionEnd < command.ExpiresAtMs || out.retentionEnd > supportstatus.MaxInteger || out.retentionEnd <= current().UnixMilli() {
		return archiveUploadAuthority{}, ErrDenied
	}
	out.command, out.approval, out.permit = command, string(approval), string(permit)
	out.live = supportarchive.LiveBinding{TargetDevice: command.TargetDevice, KeyThumbprint: command.KeyThumbprint,
		AuthorizationBinding: command.AuthorizationBinding, SecurityEpoch: epoch, RevocationFloor: command.RevocationFloor, UntilMs: out.operator.UntilMs}
	config, err := policy.VerifySupportArchiveApproval(out.approval, command, out.operator, d.configRoots, current())
	verified, permitErr := policy.VerifySupportArchivePermit(out.permit, out.approval, command, out.live, out.operator, d.configRoots, d.policyRoots, current())
	if err != nil || permitErr != nil || config.ApprovedAtMs != approvedAt || config.ExpiresAtMs != approvalUntil ||
		verified.Claims.IssuedAtMs != issuedAt || verified.Claims.ExpiresAtMs != permitUntil {
		return archiveUploadAuthority{}, ErrDenied
	}
	if len(receipt) != 0 || len(confirmation) != 0 {
		first, receiptErr := supportarchive.DecodeUploadReceipt(receipt)
		confirmed, confirmationErr := supportarchive.DecodeDeviceConfirmation(confirmation)
		if receiptErr != nil || confirmationErr != nil || first.CommandID != command.CommandID || first.RequestHash != hash ||
			first.AcceptedAtMs < issuedAt || first.AcceptedAtMs >= permitUntil || first.AcceptedAtMs > current().UnixMilli() ||
			confirmed.CommandID != command.CommandID || confirmed.RequestHash != hash || confirmed.PermitHash != permitHash {
			return archiveUploadAuthority{}, ErrDenied
		}
		out.firstReceipt = &first
	}
	return out, nil
}

func (d *supportArchiveSQLDevice) offer(ctx context.Context, tx *sql.Tx, a DeviceAuthority, at time.Time) (*archiveUploadAuthority, error) {
	started := time.Now()
	current := func() time.Time { return at.Add(time.Since(started)) }
	epoch, err := d.scope(ctx, tx, a, current())
	if err != nil {
		return nil, err
	}
	out, err := d.read(tx.QueryRowContext(ctx, `SELECT `+archiveDeviceProjection+` FROM public.managed_support_archive_device_offer($1,$2,$3,$4,$5,$6,$7)`,
		a.Binding.Device, a.Binding.Jkt, a.GrantHash, a.Binding.Session, epoch, current().UnixMilli(), d.retention.Milliseconds()), a, "", epoch, current)
	if errors.Is(err, sql.ErrNoRows) {
		if d.epoch(ctx, epoch) != nil {
			return nil, ErrDenied
		}
		return nil, nil
	}
	if err != nil {
		if errors.Is(err, ErrDenied) {
			return nil, ErrDenied
		}
		return nil, supportStatusDeviceSQLError(err)
	}
	if d.epoch(ctx, epoch) != nil {
		return nil, ErrDenied
	}
	return &out, nil
}

func (d *supportArchiveSQLDevice) load(ctx context.Context, tx *sql.Tx, a DeviceAuthority, id string, at time.Time) (archiveUploadAuthority, error) {
	started := time.Now()
	current := func() time.Time { return at.Add(time.Since(started)) }
	epoch, err := d.scope(ctx, tx, a, current())
	if err != nil || !overlayDigest(id) {
		return archiveUploadAuthority{}, ErrDenied
	}
	out, err := d.read(tx.QueryRowContext(ctx, `SELECT `+archiveDeviceProjection+` FROM public.managed_support_archive_device_load($1,$2,$3,$4,$5,$6,$7,$8)`,
		a.Binding.Device, a.Binding.Jkt, a.GrantHash, a.Binding.Session, id, epoch, current().UnixMilli(), d.retention.Milliseconds()), a, id, epoch, current)
	if err != nil {
		if errors.Is(err, ErrDenied) {
			return archiveUploadAuthority{}, ErrDenied
		}
		return archiveUploadAuthority{}, supportStatusDeviceSQLError(err)
	}
	if d.epoch(ctx, epoch) != nil {
		return archiveUploadAuthority{}, ErrDenied
	}
	return out, nil
}

func (d *supportArchiveSQLDevice) store(ctx context.Context, tx *sql.Tx, a DeviceAuthority, input archiveStoredUpload) error {
	started := time.Now()
	current := func() time.Time { return input.observedAt.Add(time.Since(started)) }
	epoch, err := d.scope(ctx, tx, a, current())
	if err != nil {
		return err
	}
	wire, err := supportarchive.EncodeUploadReceipt(input.receipt)
	confirmation, confirmErr := supportarchive.DecodeDeviceConfirmation(input.confirmation)
	if err != nil || confirmErr != nil || input.receipt.CommandID != input.binding.CommandID ||
		input.binding.TargetDevice != a.Binding.Device || input.binding.KeyThumbprint != a.Binding.Jkt ||
		confirmation.CommandID != input.receipt.CommandID || confirmation.RequestHash != input.receipt.RequestHash ||
		confirmation.ZIPSHA256 != input.binding.ApprovedSHA256 || confirmation.ManifestSHA256 != input.manifestSHA256 {
		return ErrDenied
	}
	var first []byte
	var until int64
	err = tx.QueryRowContext(ctx, `SELECT wire_receipt,authority_until_ms FROM public.managed_support_archive_device_store($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
		a.Binding.Device, a.Binding.Jkt, a.GrantHash, a.Binding.Session, input.receipt.CommandID, epoch, current().UnixMilli(), d.retention.Milliseconds(),
		input.confirmation, wire, input.ciphertext, input.binding.ExpiresAtMs).Scan(&first, &until)
	if err != nil {
		return supportStatusDeviceSQLError(err)
	}
	if !bytes.Equal(first, wire) || until < 1 || until > supportstatus.MaxInteger || current().UnixMilli() >= until || d.epoch(ctx, epoch) != nil {
		return ErrDenied
	}
	return nil
}
