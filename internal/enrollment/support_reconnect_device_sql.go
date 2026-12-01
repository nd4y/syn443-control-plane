package enrollment

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"database/sql"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusauthority"
)

// This backend always uses the caller's already authenticated transaction.
// Its external head reader must be bounded and honor context cancellation.
type supportReconnectSQLDevice struct {
	store *Store
	head  supportstatusauthority.EpochHead
	roots map[string]*ecdsa.PublicKey
}

var _ supportReconnectDeviceBackend = (*supportReconnectSQLDevice)(nil)
var _ supportReconnectReplyFence = (*supportReconnectSQLDevice)(nil)

// InstallSupportReconnect is an explicit pre-serve opt-in. No ordinary API
// constructor or startup path calls it. It supplies no owner connection.
func (a *API) InstallSupportReconnect(head supportstatusauthority.EpochHead) error {
	if a == nil || a.Store == nil || a.Store.DB == nil || a.Store.telemetryOnly || head == nil || len(a.Roots) == 0 || a.supportReconnect != nil {
		return ErrDenied
	}
	a.supportReconnect = &supportReconnectSQLDevice{store: a.Store, head: head, roots: a.Roots}
	return nil
}
func (*supportReconnectSQLDevice) String() string   { return "SupportReconnectSQLDevice([redacted])" }
func (*supportReconnectSQLDevice) GoString() string { return "SupportReconnectSQLDevice([redacted])" }

func (d *supportReconnectSQLDevice) epoch(ctx context.Context) (int64, error) {
	if ctx == nil || ctx.Err() != nil || d == nil || d.head == nil {
		return 0, ErrDenied
	}
	bounded, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	head, err := d.head(bounded)
	if err != nil || bounded.Err() != nil || head < 1 || head > supportstatus.MaxInteger {
		return 0, ErrDenied
	}
	return head, nil
}
func (d *supportReconnectSQLDevice) RevalidateReply(ctx context.Context, expected int64) error {
	actual, err := d.epoch(ctx)
	if err != nil || expected < 1 || actual != expected {
		return ErrDenied
	}
	return nil
}
func (d *supportReconnectSQLDevice) scope(ctx context.Context, tx *sql.Tx, a DeviceAuthority, at time.Time) (int64, error) {
	if d == nil || d.store == nil || tx == nil || !a.Binding.Active || !idPattern.MatchString(a.Binding.Device) ||
		!idPattern.MatchString(a.Binding.Session) || !overlayDigest(a.Binding.Jkt) || !overlayDigest(a.GrantHash) ||
		at.UnixMilli() < 1 || at.UnixMilli() >= a.AccountUntilMs || a.AccountUntilMs > supportstatus.MaxInteger {
		return 0, ErrDenied
	}
	return d.epoch(ctx)
}

const lockedSupportReconnectDeviceQuery = `SELECT command,request_hash,permit,permit_hash,issued_at_ms,permit_until_ms,state,
 result_hash,result,receipt,accepted_at_ms,authority_until_ms
 FROM public.managed_support_reconnect_device_lock($1,$2,$3,$4,$5,$6,$7,$8)`

type supportReconnectDeviceRecord struct {
	offer                                      supportReconnectDeviceOffer
	requestHash, permitHash, state, resultHash string
	original, receipt                          []byte
	issued, expires, accepted                  int64
}

func (supportReconnectDeviceRecord) String() string {
	return "SupportReconnectDeviceRecord([redacted])"
}
func (supportReconnectDeviceRecord) GoString() string {
	return "SupportReconnectDeviceRecord([redacted])"
}
func readSupportReconnectDeviceRecord(row *sql.Row, a DeviceAuthority, id string, epoch int64) (supportReconnectDeviceRecord, error) {
	var value supportReconnectDeviceRecord
	var raw, permit []byte
	var until int64
	if err := row.Scan(&raw, &value.requestHash, &permit, &value.permitHash, &value.issued, &value.expires, &value.state,
		&value.resultHash, &value.original, &value.receipt, &value.accepted, &until); err != nil {
		return value, supportStatusDeviceSQLError(err)
	}
	command, err := supportstatus.DecodeReconnectCommand(raw)
	hash, hashErr := supportstatus.ReconnectRequestHash(command)
	canonical, canonicalErr := supportStatusCanonical(command, supportstatus.MaxDocumentBytes)
	if err != nil || hashErr != nil || canonicalErr != nil || !bytes.Equal(raw, canonical) || hash != value.requestHash || command.CommandID != id ||
		command.TargetDevice != a.Binding.Device || command.KeyThumbprint != a.Binding.Jkt ||
		command.AuthorizationBinding != identity.Hash([]byte(a.Binding.Jkt+"\x00"+a.GrantHash)) || command.SecurityEpoch != epoch ||
		len(permit) == 0 || len(permit) > supportstatus.MaxSignedBytes || value.permitHash != identity.Hash(permit) ||
		value.issued < command.RequestedAtMs || value.expires <= value.issued || value.expires > command.ExpiresAtMs ||
		until < 1 || until > supportstatus.MaxInteger {
		clear(value.original)
		return supportReconnectDeviceRecord{}, ErrDenied
	}
	value.offer = supportReconnectDeviceOffer{Command: command, Permit: string(permit), Live: supportstatus.ReconnectBinding{
		TargetDevice: command.TargetDevice, KeyThumbprint: command.KeyThumbprint, AuthorizationBinding: command.AuthorizationBinding,
		SecurityEpoch: epoch, RevocationFloor: command.RevocationFloor, UntilMs: until,
	}}
	return value, nil
}
func (d *supportReconnectSQLDevice) Offer(ctx context.Context, tx *sql.Tx, a DeviceAuthority, at time.Time) (*supportReconnectDeviceOffer, error) {
	started := time.Now()
	current := func() time.Time { return at.Add(time.Since(started)) }
	epoch, err := d.scope(ctx, tx, a, current())
	if err != nil {
		return nil, err
	}
	var id string
	if err = tx.QueryRowContext(ctx, `SELECT public.managed_support_reconnect_device_candidate($1,$2,$3,$4,$5,$6)`,
		a.Binding.Device, a.Binding.Jkt, a.GrantHash, a.Binding.Session, epoch, current().UnixMilli()).Scan(&id); err != nil {
		return nil, supportStatusDeviceSQLError(err)
	}
	if id == "" {
		return nil, nil
	}
	value, err := readSupportReconnectDeviceRecord(tx.QueryRowContext(ctx, lockedSupportReconnectDeviceQuery,
		a.Binding.Device, a.Binding.Jkt, a.GrantHash, a.Binding.Session, id, epoch, current().UnixMilli(), false), a, id, epoch)
	if err != nil {
		return nil, err
	}
	defer clear(value.original)
	if value.state != "requested" || len(value.original) != 0 || len(value.receipt) != 0 {
		return nil, ErrDenied
	}
	permit, err := policy.VerifySupportReconnectPermit(value.offer.Permit, value.offer.Command, value.offer.Live, d.roots, current())
	if err != nil || permit.IssuedAtMs != value.issued || permit.ExpiresAtMs != value.expires {
		return nil, ErrDenied
	}
	var until int64
	if err = tx.QueryRowContext(ctx, `SELECT public.managed_support_reconnect_device_deliver($1,$2,$3,$4,$5,$6,$7,$8)`,
		a.Binding.Device, a.Binding.Jkt, a.GrantHash, a.Binding.Session, id, epoch, current().UnixMilli(), value.permitHash).Scan(&until); err != nil {
		return nil, supportStatusDeviceSQLError(err)
	}
	value.offer.Live.UntilMs = min(value.offer.Live.UntilMs, a.AccountUntilMs, value.expires, until)
	again, err := d.scope(ctx, tx, a, current())
	if err != nil || again != epoch || current().UnixMilli() >= value.offer.Live.UntilMs {
		return nil, ErrDenied
	}
	return &value.offer, nil
}
func (d *supportReconnectSQLDevice) Result(ctx context.Context, tx *sql.Tx, a DeviceAuthority, input supportstatus.ReconnectResult, raw []byte, at time.Time) (supportReconnectDeviceReceipt, error) {
	var empty supportReconnectDeviceReceipt
	decoded, err := supportstatus.DecodeReconnectResult(raw)
	if err != nil || decoded != input {
		return empty, identity.ErrInvalid
	}
	started := time.Now()
	current := func() time.Time { return at.Add(time.Since(started)) }
	epoch, err := d.scope(ctx, tx, a, current())
	if err != nil {
		return empty, err
	}
	value, err := readSupportReconnectDeviceRecord(tx.QueryRowContext(ctx, lockedSupportReconnectDeviceQuery, a.Binding.Device, a.Binding.Jkt,
		a.GrantHash, a.Binding.Session, input.CommandID, epoch, current().UnixMilli(), true), a, input.CommandID, epoch)
	if err != nil {
		return empty, err
	}
	defer clear(value.original)
	permit, err := policy.VerifySupportReconnectPermit(value.offer.Permit, value.offer.Command, value.offer.Live, d.roots, current())
	if err != nil || permit.IssuedAtMs != value.issued || permit.ExpiresAtMs != value.expires ||
		supportstatus.ValidateReconnectResultForCommand(input, permit, value.offer.Command, value.offer.Live, value.permitHash, current().UnixMilli()) != nil {
		return empty, ErrDenied
	}
	hash, err := supportstatus.ReconnectResultHash(input)
	if err != nil {
		return empty, identity.ErrInvalid
	}
	if value.state == "completed" {
		if value.resultHash != hash || !bytes.Equal(value.original, raw) {
			return empty, ErrConflict
		}
	} else if value.state != "requested" {
		return empty, ErrDenied
	}
	again, err := d.scope(ctx, tx, a, current())
	if err != nil || again != epoch {
		return empty, ErrDenied
	}
	var wire []byte
	var until int64
	if err = tx.QueryRowContext(ctx, `SELECT receipt,authority_until_ms FROM public.managed_support_reconnect_device_record($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
		a.Binding.Device, a.Binding.Jkt, a.GrantHash, a.Binding.Session, input.CommandID, epoch, current().UnixMilli(),
		input.RequestHash, input.PermitHash, hash, raw).Scan(&wire, &until); err != nil {
		return empty, supportStatusDeviceSQLError(err)
	}
	receipt, err := supportstatus.DecodeReconnectReceipt(wire)
	canonical, canonicalErr := supportStatusCanonical(receipt, supportstatus.MaxDocumentBytes)
	value.offer.Live.UntilMs = min(value.offer.Live.UntilMs, a.AccountUntilMs, value.expires, until)
	again, headErr := d.scope(ctx, tx, a, current())
	finished := current().UnixMilli()
	if err != nil || canonicalErr != nil || !bytes.Equal(wire, canonical) || headErr != nil || again != epoch || finished >= value.offer.Live.UntilMs ||
		receipt.CommandID != input.CommandID || receipt.RequestHash != input.RequestHash || receipt.ResultHash != hash || receipt.State != string(input.Disposition) ||
		receipt.AcceptedAtMs < value.issued || receipt.AcceptedAtMs >= value.expires || receipt.AcceptedAtMs > finished ||
		value.state == "completed" && (receipt.AcceptedAtMs != value.accepted || !bytes.Equal(wire, value.receipt)) {
		return empty, ErrDenied
	}
	return supportReconnectDeviceReceipt{Offer: value.offer, Receipt: receipt}, nil
}
