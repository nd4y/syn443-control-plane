package enrollment

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"database/sql"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/nd4y/syn443-control-plane/internal/supportdiagnostic"
	"github.com/nd4y/syn443-control-plane/internal/supportdiagnostic/contract"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusauthority"
)

type assignedRouteSQLDevice struct {
	store                    *Store
	head                     supportstatusauthority.EpochHead
	configRoots, policyRoots map[string]*ecdsa.PublicKey
}

var _ assignedRouteDeviceBackend = (*assignedRouteSQLDevice)(nil)

func (*assignedRouteSQLDevice) String() string   { return "AssignedRouteSQLDevice([redacted])" }
func (*assignedRouteSQLDevice) GoString() string { return "AssignedRouteSQLDevice([redacted])" }

// InstallSupportRouteDiagnostic is an explicit, immutable pre-serve opt-in.
// It installs no schema; the dedicated paired-file startup is default off. The existing enrollment key
// opens its own active publication; neither CONFIG nor POLICY keys are taken.
func (a *API) InstallSupportRouteDiagnostic(ctx context.Context, head supportstatusauthority.EpochHead, configRoots map[string]*ecdsa.PublicKey) error {
	if ctx == nil || a == nil || a.Store == nil || a.Store.DB == nil || a.Store.telemetryOnly || a.Clock == nil || head == nil || a.assignedRouteDiagnostic != nil {
		return ErrDenied
	}
	// The shared public-root copier checks canonical P-256 points, disjoint KIDs
	// and disjoint key points. It introduces no archive authority or wire fields.
	config, roots, err := policy.CopySupportArchiveRoots(configRoots, a.Roots)
	if err != nil {
		return ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var allowed bool
	err = a.Store.DB.QueryRowContext(ctx, `SELECT current_user=session_user AND r.rolname='syn443_identity_api'
 AND NOT(r.rolsuper OR r.rolinherit OR r.rolbypassrls OR r.rolcreatedb OR r.rolcreaterole)
 AND NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid)
 AND (SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='public'
  AND p.proname IN('managed_support_route_device_candidate','managed_support_route_device_lock','managed_support_route_device_deliver','managed_support_route_device_complete')
  AND p.prosecdef AND has_function_privilege(current_user,p.oid,'EXECUTE'))=4
 AND NOT EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='public'
  AND p.proname LIKE 'managed_support_route_%' AND p.proname NOT IN('managed_support_route_device_candidate','managed_support_route_device_lock','managed_support_route_device_deliver','managed_support_route_device_complete','managed_support_route_activation_read')
  AND has_function_privilege(current_user,p.oid,'EXECUTE'))
 AND NOT EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' AND c.relname LIKE 'managed_support_route_diagnostic_%'
  AND ((c.relkind IN('r','p') AND (has_table_privilege(current_user,c.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER') OR has_any_column_privilege(current_user,c.oid,'SELECT,INSERT,UPDATE,REFERENCES')))
    OR(c.relkind='S' AND has_sequence_privilege(current_user,c.oid,'USAGE,SELECT,UPDATE'))))
 FROM pg_roles r WHERE r.rolname=session_user`).Scan(&allowed)
	if err != nil || !allowed {
		return ErrDenied
	}
	d := &assignedRouteSQLDevice{store: a.Store, head: head, configRoots: config, policyRoots: roots}
	if _, err = d.epoch(ctx); err != nil {
		return ErrDenied
	}
	a.assignedRouteDiagnostic = &assignedRouteDevice{backend: d, configRoots: config}
	return nil
}

func (d *assignedRouteSQLDevice) epoch(ctx context.Context) (int64, error) {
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
func (d *assignedRouteSQLDevice) scope(ctx context.Context, tx *sql.Tx, a DeviceAuthority, at time.Time) (int64, error) {
	if tx == nil || a.transaction != tx || a.observedAtMs < 1 || a.observedAtMs > supportstatus.MaxInteger-900000 ||
		at.Before(time.UnixMilli(a.observedAtMs)) || at.After(time.UnixMilli(supportstatus.MaxInteger-900000)) || at.UnixMilli() >= a.AccountUntilMs ||
		a.AccountUntilMs > supportstatus.MaxInteger || !a.Binding.Active || !idPattern.MatchString(a.Binding.Device) || !idPattern.MatchString(a.Binding.Session) ||
		!overlayDigest(a.Binding.Jkt) || !overlayDigest(a.GrantHash) || a.Binding.Generation < 1 || a.Binding.Generation > supportstatus.MaxInteger {
		return 0, ErrDenied
	}
	return d.epoch(ctx)
}
func routeDeviceArgs(a DeviceAuthority, epoch int64) []any {
	return []any{a.Binding.Device, a.Binding.Jkt, a.GrantHash, a.Binding.Session, a.Binding.Generation, epoch, a.observedAtMs}
}

const routeDeviceLockQuery = `SELECT command,request_hash,approval,approval_hash,approved_at_ms,approval_until_ms,
 permit,permit_hash,issued_at_ms,permit_until_ms,actor,request_id,grant_incarnation,authority_until_ms,check_count,state,
 offer,delivered_at_ms,result,receipt,result_hash,accepted_at_ms
 FROM public.managed_support_route_device_lock($1,$2,$3,$4,$5,$6,$7,$8,$9)`

type routeDeviceStored struct {
	record              assignedRouteDeviceRecord
	permit              contract.PermitClaims
	state, resultHash   string
	raw, receipt, offer []byte
	delivered, accepted int64
	count               int
}

func (r *routeDeviceStored) clear() { clear(r.raw); clear(r.receipt); clear(r.offer) }

func (d *assignedRouteSQLDevice) locked(ctx context.Context, tx *sql.Tx, a DeviceAuthority, id string, epoch int64, completed bool, current func() time.Time) (routeDeviceStored, error) {
	var out routeDeviceStored
	var command, approval, permit []byte
	var requestHash, approvalHash, permitHash, requestID string
	var approved, approvalUntil, issued, expires, until int64
	args := append(routeDeviceArgs(a, epoch), id, completed)
	err := tx.QueryRowContext(ctx, routeDeviceLockQuery, args...).Scan(&command, &requestHash, &approval, &approvalHash, &approved, &approvalUntil,
		&permit, &permitHash, &issued, &expires, &out.record.Operator.RequesterHash, &requestID, &out.record.Operator.GrantIncarnation, &until, &out.count, &out.state,
		&out.offer, &out.delivered, &out.raw, &out.receipt, &out.resultHash, &out.accepted)
	if err != nil {
		out.clear()
		return routeDeviceStored{}, supportStatusDeviceSQLError(err)
	}
	fail := func() (routeDeviceStored, error) { out.clear(); return routeDeviceStored{}, ErrDenied }
	c, err := contract.DecodeCommand(command)
	hash, hashErr := contract.CommandHash(c)
	canonical, canonicalErr := supportStatusCanonical(c, contract.MaxDocumentBytes)
	if err != nil || hashErr != nil || canonicalErr != nil || !bytes.Equal(command, canonical) || hash != requestHash || c.CommandID != id ||
		c.TargetDevice != a.Binding.Device || c.KeyThumbprint != a.Binding.Jkt || c.AuthorizationBinding != identity.Hash([]byte(a.Binding.Jkt+"\x00"+a.GrantHash)) || c.SecurityEpoch != epoch ||
		len(approval) < 1 || len(approval) > contract.MaxSignedBytes || identity.Hash(approval) != approvalHash || len(permit) < 1 || len(permit) > contract.MaxSignedBytes || identity.Hash(permit) != permitHash ||
		until <= current().UnixMilli() || until > supportstatus.MaxInteger || out.count < 1 || out.count > 4 || out.state != "requested" && out.state != "completed" {
		return fail()
	}
	out.record.Offer = contract.DeviceOffer{Command: c, Permit: string(permit)}
	out.record.Approval = string(approval)
	out.record.epoch = epoch
	out.record.Binding = supportstatus.ReconnectBinding{TargetDevice: c.TargetDevice, KeyThumbprint: c.KeyThumbprint, AuthorizationBinding: c.AuthorizationBinding,
		SecurityEpoch: c.SecurityEpoch, RevocationFloor: c.RevocationFloor, UntilMs: until}
	out.record.Operator.UntilMs = approvalUntil
	approvedClaims, err := policy.VerifySupportRouteDiagnosticApproval(string(approval), c, out.record.Operator, d.configRoots, current())
	if err != nil || approvedClaims.ApprovedAtMs != approved || approvedClaims.ExpiresAtMs != approvalUntil {
		return fail()
	}
	// This is the existing enrollment capability, not an opener sent to CONFIG.
	active, err := d.store.loadActiveSupportPolicy(ctx, tx, a, c.RouteRef.PolicyRevision, d.policyRoots, current())
	if err != nil {
		return fail()
	}
	live, err := supportdiagnostic.VerifyActiveRouteForPermit(active.envelope, d.policyRoots, supportdiagnostic.ActivePolicy{DeviceID: a.Binding.Device, KeyThumbprint: a.Binding.Jkt,
		Revision: active.payload.Revision, ContentHash: active.payload.ContentHash}, c, out.record.Binding, current())
	if err != nil || live.CheckCount != out.count {
		return fail()
	}
	claims, err := policy.VerifySupportRouteDiagnosticPermit(string(permit), string(approval), c, live, out.record.Operator, d.configRoots, d.policyRoots, current())
	if err != nil || claims.IssuedAtMs != issued || claims.ExpiresAtMs != expires || approved < c.RequestedAtMs || approvalUntil > c.ExpiresAtMs {
		return fail()
	}
	out.permit = claims
	out.record.Binding.UntilMs = min(until, active.until, live.UntilMs, expires)
	if len(out.offer) > 0 {
		expected, err := supportStatusCanonical(out.record.Offer, contract.MaxOfferBytes)
		if err != nil || !bytes.Equal(out.offer, expected) || out.delivered < issued || out.delivered > current().UnixMilli() || out.delivered >= expires {
			return fail()
		}
	} else if out.delivered != 0 {
		return fail()
	}
	if out.state == "completed" {
		r, err := contract.DecodeDeviceReceipt(out.receipt)
		wire, e := supportStatusCanonical(r, contract.MaxDocumentBytes)
		if err != nil || e != nil || !bytes.Equal(wire, out.receipt) || r.MatchVerifiedResult(out.raw, claims, permitHash, out.count, current().UnixMilli()) != nil ||
			len(out.offer) == 0 || r.AcceptedAtMs != out.accepted || out.accepted < out.delivered || r.ResultHash != out.resultHash {
			return fail()
		}
	} else if len(out.raw) != 0 || len(out.receipt) != 0 || out.resultHash != "" || out.accepted != 0 {
		return fail()
	}
	return out, nil
}
func (d *assignedRouteSQLDevice) Load(ctx context.Context, tx *sql.Tx, a DeviceAuthority, id string, at time.Time) (*assignedRouteDeviceRecord, error) {
	started := time.Now()
	current := func() time.Time { return at.Add(time.Since(started)) }
	epoch, err := d.scope(ctx, tx, a, current())
	if err != nil {
		return nil, err
	}
	completed := id != ""
	if id == "" {
		err = tx.QueryRowContext(ctx, `SELECT public.managed_support_route_device_candidate($1,$2,$3,$4,$5,$6,$7,$8)`, append(routeDeviceArgs(a, epoch), false)...).Scan(&id)
		if err != nil {
			return nil, supportStatusDeviceSQLError(err)
		}
		if id == "" {
			return &assignedRouteDeviceRecord{empty: true, epoch: epoch}, nil
		}
	}
	r, err := d.locked(ctx, tx, a, id, epoch, completed, current)
	defer r.clear()
	if err != nil {
		return nil, err
	}
	again, err := d.scope(ctx, tx, a, current())
	if err != nil || again != epoch {
		return nil, ErrDenied
	}
	return &r.record, nil
}
func (d *assignedRouteSQLDevice) RecordOffer(ctx context.Context, tx *sql.Tx, a DeviceAuthority, c contract.Command, at time.Time) error {
	started := time.Now()
	current := func() time.Time { return at.Add(time.Since(started)) }
	epoch, err := d.scope(ctx, tx, a, current())
	if err != nil || epoch != c.SecurityEpoch {
		return ErrDenied
	}
	r, err := d.locked(ctx, tx, a, c.CommandID, epoch, false, current)
	defer r.clear()
	if err != nil {
		return err
	}
	if r.record.Offer.Command != c {
		return ErrDenied
	}
	var until int64
	args := append(routeDeviceArgs(a, epoch), c.CommandID, current().UnixMilli())
	err = tx.QueryRowContext(ctx, `SELECT public.managed_support_route_device_deliver($1,$2,$3,$4,$5,$6,$7,$8,$9)`, args...).Scan(&until)
	if err != nil {
		return supportStatusDeviceSQLError(err)
	}
	again, err := d.scope(ctx, tx, a, current())
	if err != nil || again != epoch || current().UnixMilli() >= min(until, r.record.Binding.UntilMs) {
		return ErrDenied
	}
	return nil
}
func (d *assignedRouteSQLDevice) AcceptResult(ctx context.Context, tx *sql.Tx, a DeviceAuthority, c contract.Command, raw []byte, at time.Time) (contract.DeviceReceipt, error) {
	var empty contract.DeviceReceipt
	input, err := contract.DecodeResult(raw)
	if err != nil {
		return empty, identity.ErrInvalid
	}
	started := time.Now()
	current := func() time.Time { return at.Add(time.Since(started)) }
	epoch, err := d.scope(ctx, tx, a, current())
	if err != nil || epoch != c.SecurityEpoch {
		return empty, ErrDenied
	}
	r, err := d.locked(ctx, tx, a, c.CommandID, epoch, true, current)
	defer r.clear()
	if err != nil {
		return empty, err
	}
	if r.record.Offer.Command != c || len(r.offer) == 0 || input.MatchVerifiedPermit(r.permit, identity.Hash([]byte(r.record.Offer.Permit)), r.count) != nil {
		return empty, ErrDenied
	}
	if r.state == "completed" && !bytes.Equal(r.raw, raw) {
		return empty, ErrConflict
	}
	var wire []byte
	var until int64
	args := append(routeDeviceArgs(a, epoch), c.CommandID, current().UnixMilli(), raw)
	err = tx.QueryRowContext(ctx, `SELECT receipt,authority_until_ms FROM public.managed_support_route_device_complete($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, args...).Scan(&wire, &until)
	defer clear(wire)
	if err != nil {
		return empty, supportStatusDeviceSQLError(err)
	}
	receipt, err := contract.DecodeDeviceReceipt(wire)
	canonical, canonicalErr := supportStatusCanonical(receipt, contract.MaxDocumentBytes)
	again, headErr := d.scope(ctx, tx, a, current())
	if err != nil || canonicalErr != nil || !bytes.Equal(wire, canonical) || headErr != nil || again != epoch || current().UnixMilli() >= min(until, r.record.Binding.UntilMs) ||
		receipt.MatchVerifiedResult(raw, r.permit, identity.Hash([]byte(r.record.Offer.Permit)), r.count, current().UnixMilli()) != nil ||
		r.state == "completed" && !bytes.Equal(wire, r.receipt) {
		return empty, ErrDenied
	}
	return receipt, nil
}
func (d *assignedRouteSQLDevice) RevalidateReply(ctx context.Context, a DeviceAuthority, c contract.Command, resultHash string, expectedEpoch int64, at time.Time) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	started := time.Now()
	current := func() time.Time { return at.Add(time.Since(started)) }
	epoch, err := d.epoch(ctx)
	if err != nil || epoch != expectedEpoch {
		return ErrDenied
	}
	tx, err := d.store.DB.BeginTx(ctx, nil)
	if err != nil {
		return ErrUnavailable
	}
	defer tx.Rollback()
	a.transaction = tx
	a.observedAtMs = current().UnixMilli()
	until := min(a.AccountUntilMs, a.Binding.AccessUntil*1000, a.Binding.RefreshUntil*1000)
	if c.CommandID == "" {
		// Do not project another command or route in the 204 fence.
		var ignored string
		if err = tx.QueryRowContext(ctx, `SELECT public.managed_support_route_device_candidate($1,$2,$3,$4,$5,$6,$7,$8)`, append(routeDeviceArgs(a, epoch), true)...).Scan(&ignored); err != nil || ignored != "" {
			return ErrDenied
		}
	} else {
		r, err := d.locked(ctx, tx, a, c.CommandID, epoch, resultHash != "", current)
		defer r.clear()
		if err != nil || r.record.Offer.Command != c || len(r.offer) == 0 || (resultHash != "" && (r.state != "completed" || r.resultHash != resultHash)) || (resultHash == "" && r.state != "requested") {
			return ErrDenied
		}
		until = min(until, r.record.Binding.UntilMs)
	}
	again, err := d.epoch(ctx)
	if err != nil || again != epoch || current().UnixMilli() >= until || ctx.Err() != nil {
		return ErrDenied
	}
	if err = tx.Commit(); err != nil {
		return ErrUnavailable
	}
	again, err = d.epoch(ctx)
	if err != nil || again != epoch || current().UnixMilli() >= until || ctx.Err() != nil {
		return ErrDenied
	}
	return nil
}
