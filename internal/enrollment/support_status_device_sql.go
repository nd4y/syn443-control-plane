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
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusauthority"
)

// The SQL backend is called only within the authenticated device transaction.
// Its SQL functions have fixed device scope and never open a second connection.
type supportStatusSQLDevice struct {
	store *Store
	head  supportstatusauthority.EpochHead
	roots map[string]*ecdsa.PublicKey
}

var _ supportStatusDeviceBackend = (*supportStatusSQLDevice)(nil)

// InstallSupportStatus configures the trusted device API before serving.
// Creation of the API itself does not activate these endpoints.
func (a *API) InstallSupportStatus(head supportstatusauthority.EpochHead) error {
	if a == nil || a.Store == nil || a.Store.DB == nil || a.Store.telemetryOnly || head == nil ||
		len(a.Roots) == 0 || a.supportStatus != nil {
		return ErrDenied
	}
	a.supportStatus = &supportStatusSQLDevice{store: a.Store, head: head, roots: a.Roots}
	return nil
}

const lockedSupportStatusDeviceQuery = `SELECT command,request_hash,permit,permit_hash,issued_at_ms,permit_until_ms,state,
 result_hash,result,accepted_at_ms,authority_until_ms
 FROM public.managed_support_status_device_lock($1,$2,$3,$4,$5,$6,$7,$8)`

func (*supportStatusSQLDevice) String() string   { return "SupportStatusSQLDevice([redacted])" }
func (*supportStatusSQLDevice) GoString() string { return "SupportStatusSQLDevice([redacted])" }

type supportStatusDeviceRecord struct {
	command                   supportstatus.Command
	requestHash, permitHash   string
	permit, original          []byte
	state, resultHash         string
	issued, expires, accepted int64
	authorityUntil            int64
}

func (supportStatusDeviceRecord) String() string   { return "SupportStatusDeviceRecord([redacted])" }
func (supportStatusDeviceRecord) GoString() string { return "SupportStatusDeviceRecord([redacted])" }

func (d *supportStatusSQLDevice) scope(ctx context.Context, tx *sql.Tx, a DeviceAuthority, at time.Time) (int64, error) {
	if ctx == nil || ctx.Err() != nil || d == nil || d.store == nil || d.head == nil || tx == nil ||
		!a.Binding.Active || !idPattern.MatchString(a.Binding.Device) || !idPattern.MatchString(a.Binding.Session) ||
		!overlayDigest(a.Binding.Jkt) || !overlayDigest(a.GrantHash) || at.UnixMilli() < 1 ||
		at.UnixMilli() >= a.AccountUntilMs || a.AccountUntilMs > supportstatus.MaxInteger {
		return 0, ErrDenied
	}
	epoch, err := d.head(ctx)
	if err != nil || epoch < 1 || epoch > supportstatus.MaxInteger || ctx.Err() != nil {
		return 0, ErrDenied
	}
	return epoch, nil
}

func supportStatusDeviceSQLError(err error) error {
	if err == nil {
		return nil
	}
	var sqlState interface{ SQLState() string }
	if errors.Is(err, sql.ErrNoRows) {
		return ErrDenied
	}
	if errors.As(err, &sqlState) {
		switch sqlState.SQLState() {
		case "42501":
			return ErrDenied
		case "23505":
			return ErrConflict
		}
	}
	return ErrUnavailable
}

func readSupportStatusDeviceRecord(row *sql.Row, a DeviceAuthority, id string, epoch int64) (supportStatusDeviceRecord, error) {
	var record supportStatusDeviceRecord
	var raw []byte
	if err := row.Scan(&raw, &record.requestHash, &record.permit, &record.permitHash, &record.issued, &record.expires,
		&record.state, &record.resultHash, &record.original, &record.accepted, &record.authorityUntil); err != nil {
		return supportStatusDeviceRecord{}, supportStatusDeviceSQLError(err)
	}
	command, err := supportstatus.DecodeCommand(raw)
	hash, hashErr := supportstatus.RequestHash(command)
	if err != nil || hashErr != nil || hash != record.requestHash || command.CommandID != id ||
		command.TargetDevice != a.Binding.Device || command.KeyThumbprint != a.Binding.Jkt ||
		command.AuthorizationBinding != identity.Hash([]byte(a.Binding.Jkt+"\x00"+a.GrantHash)) ||
		command.SecurityEpoch != epoch || record.permitHash != identity.Hash(record.permit) ||
		record.issued < command.RequestedAtMs || record.expires <= record.issued || record.expires > command.ExpiresAtMs ||
		record.authorityUntil < 1 || record.authorityUntil > supportstatus.MaxInteger {
		clear(record.original)
		return supportStatusDeviceRecord{}, ErrDenied
	}
	record.command = command
	return record, nil
}

func (d *supportStatusSQLDevice) Offer(ctx context.Context, tx *sql.Tx, a DeviceAuthority, at time.Time) (*supportStatusDeviceOffer, error) {
	started := time.Now()
	current := func() time.Time { return at.Add(time.Since(started)) }
	epoch, err := d.scope(ctx, tx, a, current())
	if err != nil {
		return nil, err
	}
	var id string
	err = tx.QueryRowContext(ctx, `SELECT public.managed_support_status_device_candidate($1,$2,$3,$4,$5,$6)`,
		a.Binding.Device, a.Binding.Jkt, a.GrantHash, a.Binding.Session, epoch, current().UnixMilli()).Scan(&id)
	if err != nil {
		return nil, supportStatusDeviceSQLError(err)
	}
	if id == "" {
		return nil, nil
	}
	record, err := readSupportStatusDeviceRecord(tx.QueryRowContext(ctx, lockedSupportStatusDeviceQuery, a.Binding.Device, a.Binding.Jkt,
		a.GrantHash, a.Binding.Session, id, epoch, current().UnixMilli(), false), a, id, epoch)
	if err != nil {
		return nil, err
	}
	defer clear(record.original)
	if record.state != "requested" || len(record.original) != 0 ||
		current().UnixMilli() >= min(record.expires, record.authorityUntil) {
		return nil, ErrDenied
	}
	permit, err := policy.VerifySupportStatusPermit(string(record.permit), record.command, d.roots, current())
	if err != nil || permit.IssuedAtMs != record.issued || permit.ExpiresAtMs != record.expires {
		return nil, ErrDenied
	}
	var liveUntil int64
	err = tx.QueryRowContext(ctx, `SELECT public.managed_support_status_device_deliver($1,$2,$3,$4,$5,$6,$7,$8)`,
		a.Binding.Device, a.Binding.Jkt, a.GrantHash, a.Binding.Session, id, epoch, current().UnixMilli(), record.permitHash).Scan(&liveUntil)
	if err != nil {
		return nil, supportStatusDeviceSQLError(err)
	}
	until := min(a.AccountUntilMs, record.authorityUntil, record.expires, liveUntil)
	again, err := d.scope(ctx, tx, a, current())
	if err != nil || again != epoch || current().UnixMilli() >= until {
		return nil, ErrDenied
	}
	return &supportStatusDeviceOffer{
		Command: record.command, Permit: string(record.permit),
		UntilMs: until,
	}, nil
}

func (d *supportStatusSQLDevice) Result(ctx context.Context, tx *sql.Tx, a DeviceAuthority, result supportstatus.Result,
	raw []byte, at time.Time) (supportStatusDeviceReceipt, error) {
	var empty supportStatusDeviceReceipt
	decoded, err := supportstatus.DecodeResult(raw)
	if err != nil || decoded != result {
		return empty, identity.ErrInvalid
	}
	started := time.Now()
	current := func() time.Time { return at.Add(time.Since(started)) }
	epoch, err := d.scope(ctx, tx, a, current())
	if err != nil {
		return empty, err
	}
	// Publication/activation locks precede status command locks.
	policyUntil, err := d.store.VerifySupportStatusPolicy(ctx, tx, a, result.Snapshot, d.roots, current())
	if err != nil {
		return empty, err
	}
	record, err := readSupportStatusDeviceRecord(tx.QueryRowContext(ctx, lockedSupportStatusDeviceQuery, a.Binding.Device, a.Binding.Jkt,
		a.GrantHash, a.Binding.Session, result.CommandID, epoch, current().UnixMilli(), true), a, result.CommandID, epoch)
	if err != nil {
		return empty, err
	}
	defer clear(record.original)
	if record.requestHash != result.RequestHash || record.permitHash != result.PermitHash {
		return empty, ErrDenied
	}
	verifiedAt := current()
	hash, err := supportstatus.ResultHash(result)
	if err != nil {
		return empty, identity.ErrInvalid
	}
	acceptUntil := min(policyUntil, record.authorityUntil, a.AccountUntilMs)
	if record.state == "completed" {
		if record.resultHash != hash || !bytes.Equal(record.original, raw) {
			return empty, ErrConflict
		}
		if supportstatus.ValidateResultCaptureAt(result, record.accepted) != nil || record.accepted < record.issued || record.accepted >= record.expires {
			return empty, ErrDenied
		}
	} else {
		permit, err := policy.VerifySupportStatusPermit(string(record.permit), record.command, d.roots, verifiedAt)
		if record.state != "requested" || err != nil || permit.IssuedAtMs != record.issued || permit.ExpiresAtMs != record.expires ||
			supportstatus.ValidateResultForCommand(result, permit, record.command, record.permitHash, verifiedAt.UnixMilli()) != nil {
			return empty, ErrDenied
		}
		acceptUntil = min(acceptUntil, record.expires)
	}
	check, err := d.scope(ctx, tx, a, current())
	if err != nil || check != epoch || current().UnixMilli() >= acceptUntil {
		return empty, ErrDenied
	}
	var receipt supportstatus.Receipt
	var liveUntil int64
	err = tx.QueryRowContext(ctx, `SELECT command_id,request_hash,result_hash,accepted_at_ms,authority_until_ms
	 FROM public.managed_support_status_device_record($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`, a.Binding.Device,
		a.Binding.Jkt, a.GrantHash, a.Binding.Session, result.CommandID, epoch, verifiedAt.UnixMilli(),
		record.requestHash, record.permitHash, hash, raw).
		Scan(&receipt.CommandID, &receipt.RequestHash, &receipt.ResultHash, &receipt.AcceptedAtMs, &liveUntil)
	if err != nil {
		return empty, supportStatusDeviceSQLError(err)
	}
	receipt.SchemaVersion, receipt.State = 1, "completed"
	check, err = d.scope(ctx, tx, a, current())
	until := min(acceptUntil, liveUntil)
	finishedAt := current().UnixMilli()
	if err != nil || check != epoch || finishedAt >= until || receipt.Validate() != nil || receipt.AcceptedAtMs > finishedAt ||
		receipt.CommandID != result.CommandID || receipt.RequestHash != result.RequestHash || receipt.ResultHash != hash ||
		(record.state == "completed" && receipt.AcceptedAtMs != record.accepted) ||
		(record.state == "requested" && supportstatus.ValidateResultCaptureAt(result, finishedAt) != nil) ||
		supportstatus.ValidateResultCaptureAt(result, receipt.AcceptedAtMs) != nil {
		return empty, ErrDenied
	}
	return supportStatusDeviceReceipt{Receipt: receipt, UntilMs: until}, nil
}
