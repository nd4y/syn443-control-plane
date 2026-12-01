package supportdiagnosticstore

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/nd4y/syn443-control-plane/internal/supportdiagnostic/contract"
)

const (
	approveStage = "support.route-diagnostic.approve"
	issueStage   = "support.route-diagnostic.issue"
	deliverStage = "support.route-diagnostic.deliver"
	acceptStage  = "support.route-diagnostic.result.accept"
	cancelStage  = "support.route-diagnostic.cancel"
)

func (s *Store) Create(ctx context.Context, actor, requestID string, input []byte, command contract.Command, now time.Time) (Metadata, error) {
	if ctx == nil || s == nil || !validTime(now) || len(input) < 1 || len(input) > contract.MaxDocumentBytes {
		return Metadata{}, contract.ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	input = bytes.Clone(input)
	defer clear(input)
	request, err := contract.DecodeRequest(input)
	id, ie := CommandID(actor, requestID)
	if err != nil || ie != nil || id != command.CommandID || contract.ValidateCommandForRequest(command, request) != nil || !bytes.Equal(input, canonical(request)) {
		return Metadata{}, contract.ErrInvalid
	}
	current := advancing(now)
	tx, err := s.begin(ctx)
	if err != nil {
		return Metadata{}, err
	}
	defer tx.Rollback()
	hash, _ := contract.CommandHash(command)
	r := stored{Metadata: Metadata{Command: command, State: "requested"}, actor: actor, requestID: requestID, input: input, inputHash: identity.Hash(input), requestHash: hash}
	check := r.check(contract.RequestGrant, actor, "")
	a, err := s.authorize(ctx, tx, check, current())
	if err != nil {
		return Metadata{}, err
	}
	if pendingLock(ctx, tx, command.TargetDevice) != nil || commandLock(ctx, tx, id) != nil {
		return Metadata{}, ErrUnavailable
	}
	a, err = s.authorize(ctx, tx, check, current())
	if err != nil {
		return Metadata{}, err
	}
	prior, err := read(ctx, tx, id, true)
	exists := err == nil
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return Metadata{}, ErrUnavailable
	}
	if exists {
		if prior.actor != actor || prior.requestID != requestID || prior.Command != command || !bytes.Equal(prior.input, input) || prior.incarnation != a.operator.GrantIncarnation {
			return Metadata{}, ErrConflict
		}
		r = prior
		if firstAudit(ctx, tx, r, contract.RequestGrant, r.actor, r.inputHash, r.requestHash, r.created) != nil {
			return Metadata{}, ErrUnavailable
		}
		if verifyLineage(ctx, tx, r) != nil {
			return Metadata{}, ErrUnavailable
		}
	} else {
		if alive(command, current()) != nil || a.live.UntilMs-current().UnixMilli() < contract.MinTTLSeconds*1000 {
			return Metadata{}, ErrDenied
		}
		if err = pendingAvailable(ctx, tx, command, current()); err != nil {
			return Metadata{}, err
		}
		r.incarnation = a.operator.GrantIncarnation
		r.checkCount = a.live.CheckCount
		r.retention = command.ExpiresAtMs + s.retention.Milliseconds()
		r.created = current().UnixMilli()
		if !stamp(r.retention) {
			return Metadata{}, ErrDenied
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO public.managed_support_route_diagnostic_commands(id,device,requested_by,request_id,input,input_hash,request_hash,command,request_grant_incarnation,
 requested_at_ms,created_at_ms,expires_at_ms,state,route_ref,check_count,retention_until_ms) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,'requested',$13,$14,$15)`, id, command.TargetDevice, actor, requestID, input, r.inputHash, r.requestHash, canonical(command), r.incarnation, command.RequestedAtMs, r.created, command.ExpiresAtMs, canonical(command.RouteRef), r.checkCount, r.retention)
		if err != nil {
			return Metadata{}, ErrUnavailable
		}
	}
	op := &operation{tx: tx, row: r, check: r.check(contract.RequestGrant, actor, ""), current: current, until: a.live.UntilMs}
	fence := func(a authority, at time.Time) error {
		if !exists && a.live.UntilMs-at.UnixMilli() < contract.MinTTLSeconds*1000 {
			return ErrDenied
		}
		return alive(command, at)
	}
	if err = s.finish(ctx, op, r.inputHash, r.requestHash, r.created, exists, fence); err != nil {
		return Metadata{}, err
	}
	return r.Metadata, nil
}

type assertion struct {
	raw       []byte
	hash      string
	at, until int64
}

func readApproval(ctx context.Context, tx *sql.Tx, r stored) (assertion, error) {
	var a assertion
	err := tx.QueryRowContext(ctx, `SELECT approval,approval_hash,approved_at_ms,expires_at_ms FROM public.managed_support_route_diagnostic_approvals WHERE command_id=$1 FOR SHARE`, r.Command.CommandID).Scan(&a.raw, &a.hash, &a.at, &a.until)
	if err != nil {
		return a, err
	}
	if len(a.raw) < 1 || len(a.raw) > contract.MaxSignedBytes || a.hash != identity.Hash(a.raw) || !stamp(a.at) || !stamp(a.until) {
		return assertion{}, ErrUnavailable
	}
	if firstAudit(ctx, tx, r, approveStage, r.actor, r.requestHash, a.hash, a.at) != nil {
		return assertion{}, ErrUnavailable
	}
	return a, nil
}
func (s *Store) validateApproval(row assertion, op *operation, a authority, at time.Time) error {
	claims, err := policy.VerifySupportRouteDiagnosticApproval(string(row.raw), op.row.Command, a.operator, s.configRoots, at)
	if err != nil || claims.ApprovedAtMs != row.at || claims.ExpiresAtMs != row.until {
		return ErrDenied
	}
	return nil
}

// Approve retains the first CONFIG compact. A valid retry may supply no signer;
// it verifies the original bytes and their audit rather than signing again.
func (s *Store) Approve(ctx context.Context, id string, signer Signer, now time.Time) (string, error) {
	if ctx == nil {
		return "", ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	op, err := s.load(ctx, id, approveStage, "", "", now)
	if err != nil {
		return "", err
	}
	defer op.tx.Rollback()
	if op.row.State != "requested" {
		return "", ErrConflict
	}
	a, err := s.revalidate(ctx, op)
	if err != nil {
		return "", err
	}
	row, err := readApproval(ctx, op.tx, op.row)
	exists := err == nil
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", ErrUnavailable
	}
	if !exists {
		at := op.current()
		compact, e := policy.IssueSupportRouteDiagnosticApproval(op.row.Command, a.operator, signer.KeyID, signer.Key, at)
		if e != nil {
			return "", ErrDenied
		}
		claims, e := policy.VerifySupportRouteDiagnosticApproval(compact, op.row.Command, a.operator, s.configRoots, at)
		if e != nil {
			return "", ErrDenied
		}
		row = assertion{raw: []byte(compact), hash: identity.Hash([]byte(compact)), at: claims.ApprovedAtMs, until: claims.ExpiresAtMs}
		if _, err = op.tx.ExecContext(ctx, `INSERT INTO public.managed_support_route_diagnostic_approvals(command_id,approval,approval_hash,approved_at_ms,expires_at_ms) VALUES($1,$2,$3,$4,$5)`, id, row.raw, row.hash, row.at, row.until); err != nil {
			return "", ErrUnavailable
		}
	}
	defer clear(row.raw)
	fence := func(a authority, at time.Time) error { return s.validateApproval(row, op, a, at) }
	if err = s.finish(ctx, op, op.row.requestHash, row.hash, row.at, exists, fence); err != nil {
		return "", err
	}
	return string(row.raw), nil
}
func readPermit(ctx context.Context, tx *sql.Tx, r stored, approval assertion) (assertion, error) {
	var p assertion
	var approvalHash string
	err := tx.QueryRowContext(ctx, `SELECT permit,permit_hash,issued_at_ms,expires_at_ms,approval_hash FROM public.managed_support_route_diagnostic_permits WHERE command_id=$1 FOR SHARE`, r.Command.CommandID).Scan(&p.raw, &p.hash, &p.at, &p.until, &approvalHash)
	if err != nil {
		return p, err
	}
	if len(p.raw) < 1 || len(p.raw) > contract.MaxSignedBytes || p.hash != identity.Hash(p.raw) || approvalHash != approval.hash || !stamp(p.at) || !stamp(p.until) ||
		p.at < approval.at || p.at-approval.at > 180000 || p.until > approval.until {
		return assertion{}, ErrUnavailable
	}
	if firstAudit(ctx, tx, r, issueStage, r.actor, approval.hash, p.hash, p.at) != nil {
		return assertion{}, ErrUnavailable
	}
	return p, nil
}
func (s *Store) validatePermit(p, approval assertion, op *operation, a authority, at time.Time) (contract.PermitClaims, error) {
	claims, err := policy.VerifySupportRouteDiagnosticPermit(string(p.raw), string(approval.raw), op.row.Command, a.live, a.operator, s.configRoots, s.policyRoots, at)
	if err != nil || claims.IssuedAtMs != p.at || claims.ExpiresAtMs != p.until {
		return contract.PermitClaims{}, ErrDenied
	}
	return claims, nil
}
func (s *Store) Issue(ctx context.Context, id string, signer Signer, now time.Time) (contract.DeviceOffer, error) {
	if ctx == nil {
		return contract.DeviceOffer{}, ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	op, err := s.load(ctx, id, issueStage, "", "", now)
	if err != nil {
		return contract.DeviceOffer{}, err
	}
	defer op.tx.Rollback()
	if op.row.State != "requested" {
		return contract.DeviceOffer{}, ErrConflict
	}
	approval, err := readApproval(ctx, op.tx, op.row)
	if err != nil {
		return contract.DeviceOffer{}, ErrDenied
	}
	defer clear(approval.raw)
	a, err := s.revalidate(ctx, op)
	if err != nil {
		return contract.DeviceOffer{}, err
	}
	p, err := readPermit(ctx, op.tx, op.row, approval)
	exists := err == nil
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return contract.DeviceOffer{}, ErrUnavailable
	}
	if !exists {
		at := op.current()
		compact, e := policy.IssueSupportRouteDiagnosticPermit(op.row.Command, string(approval.raw), s.configRoots, a.live, a.operator, signer.KeyID, signer.Key, at)
		if e != nil {
			return contract.DeviceOffer{}, ErrDenied
		}
		claims, e := policy.VerifySupportRouteDiagnosticPermit(compact, string(approval.raw), op.row.Command, a.live, a.operator, s.configRoots, s.policyRoots, at)
		if e != nil {
			return contract.DeviceOffer{}, ErrDenied
		}
		p = assertion{raw: []byte(compact), hash: identity.Hash([]byte(compact)), at: claims.IssuedAtMs, until: claims.ExpiresAtMs}
		if _, err = op.tx.ExecContext(ctx, `INSERT INTO public.managed_support_route_diagnostic_permits(command_id,approval_hash,permit,permit_hash,issued_at_ms,expires_at_ms) VALUES($1,$2,$3,$4,$5,$6)`, id, approval.hash, p.raw, p.hash, p.at, p.until); err != nil {
			return contract.DeviceOffer{}, ErrUnavailable
		}
	}
	defer clear(p.raw)
	fence := func(a authority, at time.Time) error { _, e := s.validatePermit(p, approval, op, a, at); return e }
	if err = s.finish(ctx, op, approval.hash, p.hash, p.at, exists, fence); err != nil {
		return contract.DeviceOffer{}, err
	}
	return contract.DeviceOffer{Command: op.row.Command, Permit: string(p.raw)}, nil
}

func readDelivery(ctx context.Context, tx *sql.Tx, r stored, p assertion) ([]byte, int64, error) {
	var raw []byte
	var hash string
	var at int64
	err := tx.QueryRowContext(ctx, `SELECT offer,permit_hash,delivered_at_ms FROM public.managed_support_route_diagnostic_deliveries WHERE command_id=$1 FOR SHARE`, r.Command.CommandID).Scan(&raw, &hash, &at)
	if err != nil {
		return nil, 0, err
	}
	offer, e := contract.DecodeDeviceOffer(raw)
	if e != nil || offer.Command != r.Command || offer.Permit != string(p.raw) || !bytes.Equal(raw, canonical(offer)) || hash != p.hash || at < p.at || at >= p.until {
		return nil, 0, ErrUnavailable
	}
	if firstAudit(ctx, tx, r, deliverStage, r.Command.TargetDevice, p.hash, identity.Hash(raw), at) != nil {
		return nil, 0, ErrUnavailable
	}
	return raw, at, nil
}

// Every later load and post-commit projection retains the first stage audit
// links, even when its own method does not return those server-private bytes.
func verifyLineage(ctx context.Context, tx *sql.Tx, r stored) error {
	if r.State == "canceled" && canceledAudit(ctx, tx, r) != nil {
		return ErrUnavailable
	}
	a, err := readApproval(ctx, tx, r)
	if errors.Is(err, sql.ErrNoRows) {
		return noLaterRows(ctx, tx, r.Command.CommandID, "approval")
	}
	if err != nil {
		return err
	}
	defer clear(a.raw)
	p, err := readPermit(ctx, tx, r, a)
	if errors.Is(err, sql.ErrNoRows) {
		return noLaterRows(ctx, tx, r.Command.CommandID, "permit")
	}
	if err != nil {
		return err
	}
	defer clear(p.raw)
	d, delivered, err := readDelivery(ctx, tx, r, p)
	if errors.Is(err, sql.ErrNoRows) {
		return noLaterRows(ctx, tx, r.Command.CommandID, "delivery")
	}
	if err != nil {
		return err
	}
	defer clear(d)
	var raw, wire []byte
	var hash, permitHash string
	var accepted int64
	err = tx.QueryRowContext(ctx, `SELECT result,receipt,result_hash,permit_hash,accepted_at_ms FROM public.managed_support_route_diagnostic_results WHERE command_id=$1 FOR SHARE`, r.Command.CommandID).Scan(&raw, &wire, &hash, &permitHash, &accepted)
	if errors.Is(err, sql.ErrNoRows) && r.State != "completed" {
		return nil
	}
	if err != nil {
		return ErrUnavailable
	}
	defer clear(raw)
	defer clear(wire)
	result, re := contract.DecodeResult(raw)
	receipt, ce := contract.DecodeDeviceReceipt(wire)
	if re != nil || ce != nil || r.State != "completed" || hash != identity.Hash(raw) || permitHash != p.hash || result.PermitHash != p.hash || result.CommandID != r.Command.CommandID || result.RequestHash != r.requestHash || len(result.Checks) != r.checkCount ||
		receipt.CommandID != r.Command.CommandID || receipt.RequestHash != r.requestHash || receipt.ResultHash != hash || receipt.AcceptedAtMs != accepted || !bytes.Equal(wire, canonical(receipt)) || accepted < delivered || accepted >= p.until {
		return ErrUnavailable
	}
	return firstAudit(ctx, tx, r, acceptStage, r.Command.TargetDevice, p.hash, hash, accepted)
}
func canceledAudit(ctx context.Context, tx *sql.Tx, r stored) error {
	var n int
	if tx.QueryRowContext(ctx, `SELECT count(*) FROM(SELECT id FROM public.catalog_audit WHERE actor=$1 AND action='support.route-diagnostic.cancel'
 AND target=$2 AND request_id=$3 AND before_hash=$4 AND after_hash='' AND outcome='allowed' AND observed_at>=$5 AND observed_at<=$6 FOR SHARE) a`,
		r.actor, r.Command.TargetDevice, r.requestID, r.requestHash, r.Command.RequestedAtMs/1000, (r.Command.ExpiresAtMs-1)/1000).Scan(&n) != nil || n != 1 {
		return ErrUnavailable
	}
	return nil
}
func noLaterRows(ctx context.Context, tx *sql.Tx, id, missing string) error {
	var exists bool
	err := tx.QueryRowContext(ctx, `SELECT ($2='approval' AND EXISTS(SELECT 1 FROM public.managed_support_route_diagnostic_permits WHERE command_id=$1))
 OR($2 IN('approval','permit') AND EXISTS(SELECT 1 FROM public.managed_support_route_diagnostic_deliveries WHERE command_id=$1))
 OR EXISTS(SELECT 1 FROM public.managed_support_route_diagnostic_results WHERE command_id=$1)`, id, missing).Scan(&exists)
	if err != nil || exists {
		return ErrUnavailable
	}
	return nil
}
func (s *Store) Deliver(ctx context.Context, device, id string, now time.Time) (contract.DeviceOffer, error) {
	if ctx == nil {
		return contract.DeviceOffer{}, ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	op, err := s.load(ctx, id, deliverStage, device, "", now)
	if err != nil {
		return contract.DeviceOffer{}, err
	}
	defer op.tx.Rollback()
	if device != op.row.Command.TargetDevice {
		return contract.DeviceOffer{}, ErrDenied
	}
	if op.row.State != "requested" {
		return contract.DeviceOffer{}, ErrConflict
	}
	approval, err := readApproval(ctx, op.tx, op.row)
	if err != nil {
		return contract.DeviceOffer{}, ErrDenied
	}
	defer clear(approval.raw)
	p, err := readPermit(ctx, op.tx, op.row, approval)
	if err != nil {
		return contract.DeviceOffer{}, ErrDenied
	}
	defer clear(p.raw)
	first, delivered, err := readDelivery(ctx, op.tx, op.row, p)
	exists := err == nil
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return contract.DeviceOffer{}, ErrUnavailable
	}
	offer := contract.DeviceOffer{Command: op.row.Command, Permit: string(p.raw)}
	if !exists {
		first = canonical(offer)
		delivered = op.current().UnixMilli()
		if _, err = op.tx.ExecContext(ctx, `INSERT INTO public.managed_support_route_diagnostic_deliveries(command_id,permit_hash,delivered_at_ms,offer) VALUES($1,$2,$3,$4)`, id, p.hash, delivered, first); err != nil {
			return contract.DeviceOffer{}, ErrUnavailable
		}
	}
	defer clear(first)
	fence := func(a authority, at time.Time) error {
		_, e := s.validatePermit(p, approval, op, a, at)
		if delivered > at.UnixMilli() {
			return ErrDenied
		}
		return e
	}
	if err = s.finish(ctx, op, p.hash, identity.Hash(first), delivered, exists, fence); err != nil {
		return contract.DeviceOffer{}, err
	}
	return offer, nil
}

func (s *Store) Accept(ctx context.Context, device, id string, raw []byte, now time.Time) (contract.DeviceReceipt, error) {
	if ctx == nil || len(raw) < 1 || len(raw) > contract.MaxDocumentBytes {
		return contract.DeviceReceipt{}, contract.ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	raw = bytes.Clone(raw)
	defer clear(raw)
	result, err := contract.DecodeResult(raw)
	if err != nil || result.CommandID != id {
		return contract.DeviceReceipt{}, contract.ErrInvalid
	}
	op, err := s.load(ctx, id, acceptStage, device, identity.Hash(raw), now)
	if err != nil {
		return contract.DeviceReceipt{}, err
	}
	defer op.tx.Rollback()
	if device != op.row.Command.TargetDevice {
		return contract.DeviceReceipt{}, ErrDenied
	}
	if op.row.State != "requested" && op.row.State != "completed" {
		return contract.DeviceReceipt{}, ErrConflict
	}
	approval, err := readApproval(ctx, op.tx, op.row)
	if err != nil {
		return contract.DeviceReceipt{}, ErrDenied
	}
	defer clear(approval.raw)
	p, err := readPermit(ctx, op.tx, op.row, approval)
	if err != nil {
		return contract.DeviceReceipt{}, ErrDenied
	}
	defer clear(p.raw)
	offer, delivered, err := readDelivery(ctx, op.tx, op.row, p)
	if err != nil {
		return contract.DeviceReceipt{}, ErrDenied
	}
	defer clear(offer)
	a, err := s.revalidate(ctx, op)
	if err != nil {
		return contract.DeviceReceipt{}, err
	}
	claims, err := s.validatePermit(p, approval, op, a, op.current())
	if err != nil || result.MatchVerifiedPermit(claims, p.hash, a.live.CheckCount) != nil {
		return contract.DeviceReceipt{}, ErrDenied
	}
	receipt := contract.DeviceReceipt{SchemaVersion: 1, Action: contract.Action, CommandID: id, RequestHash: op.row.requestHash, ResultHash: identity.Hash(raw), AcceptedAtMs: op.current().UnixMilli()}
	exists := op.row.State == "completed"
	if exists {
		var original, wire []byte
		var hash, permitHash string
		var accepted int64
		if op.tx.QueryRowContext(ctx, `SELECT result,receipt,result_hash,permit_hash,accepted_at_ms FROM public.managed_support_route_diagnostic_results WHERE command_id=$1 FOR SHARE`, id).Scan(&original, &wire, &hash, &permitHash, &accepted) != nil {
			return contract.DeviceReceipt{}, ErrUnavailable
		}
		defer clear(original)
		defer clear(wire)
		if !bytes.Equal(original, raw) {
			return contract.DeviceReceipt{}, ErrConflict
		}
		receipt, err = contract.DecodeDeviceReceipt(wire)
		if err != nil || !bytes.Equal(wire, canonical(receipt)) || receipt.ResultHash != hash || hash != identity.Hash(raw) || permitHash != p.hash || receipt.AcceptedAtMs != accepted {
			return contract.DeviceReceipt{}, ErrUnavailable
		}
		if firstAudit(ctx, op.tx, op.row, acceptStage, device, p.hash, hash, accepted) != nil {
			return contract.DeviceReceipt{}, ErrUnavailable
		}
	} else {
		if receipt.AcceptedAtMs < delivered {
			return contract.DeviceReceipt{}, ErrDenied
		}
		if _, err = op.tx.ExecContext(ctx, `INSERT INTO public.managed_support_route_diagnostic_results(command_id,result_hash,permit_hash,result,receipt,accepted_at_ms) VALUES($1,$2,$3,$4,$5,$6)`, id, receipt.ResultHash, p.hash, raw, canonical(receipt), receipt.AcceptedAtMs); err != nil {
			return contract.DeviceReceipt{}, ErrUnavailable
		}
		if _, err = op.tx.ExecContext(ctx, `UPDATE public.managed_support_route_diagnostic_commands SET state='completed' WHERE id=$1`, id); err != nil {
			return contract.DeviceReceipt{}, ErrUnavailable
		}
		op.row.State = "completed"
	}
	fence := func(a authority, at time.Time) error {
		claims, e := s.validatePermit(p, approval, op, a, at)
		if e != nil {
			return e
		}
		if receipt.MatchVerifiedResult(raw, claims, p.hash, a.live.CheckCount, at.UnixMilli()) != nil {
			return ErrDenied
		}
		return nil
	}
	if err = s.finish(ctx, op, p.hash, receipt.ResultHash, receipt.AcceptedAtMs, exists, fence); err != nil {
		return contract.DeviceReceipt{}, err
	}
	return receipt, nil
}

func (s *Store) Cancel(ctx context.Context, actor, id string, now time.Time) (Metadata, error) {
	if ctx == nil {
		return Metadata{}, ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	op, err := s.load(ctx, id, cancelStage, actor, "", now)
	if err != nil {
		return Metadata{}, err
	}
	defer op.tx.Rollback()
	if actor != op.row.actor {
		return Metadata{}, ErrDenied
	}
	retry := op.row.State == "canceled"
	if op.row.State != "requested" && !retry {
		return Metadata{}, ErrConflict
	}
	if !retry {
		if _, err = op.tx.ExecContext(ctx, `UPDATE public.managed_support_route_diagnostic_commands SET state='canceled' WHERE id=$1`, id); err != nil {
			return Metadata{}, ErrUnavailable
		}
		op.row.State = "canceled"
	}
	if err = s.finish(ctx, op, op.row.requestHash, "", op.current().UnixMilli(), retry, func(_ authority, at time.Time) error { return alive(op.row.Command, at) }); err != nil {
		return Metadata{}, err
	}
	return op.row.Metadata, nil
}
