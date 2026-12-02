package deviceprovisioning

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"database/sql"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/catalog"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/nd4y/syn443-control-plane/internal/supportdiagnostic/contract"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusauthority"
)

// Explicit owner definition only; no importer, constructor or startup installs it.
//
//go:embed support_route_diagnostic_result.sql
var routeDiagnosticResultReadSchema string

// RouteDiagnosticResultReader is an unregistered internal Control component.
// Read authenticates and consumes the exact proof itself. A future HTTP adapter
// must delegate exactly once before generic catalog proof consumption. This is
// not an already-authenticated callback and accepts no actor-supplied scope.
// It has no encryption or signing key and never opens an old publication.
type RouteDiagnosticResultReader struct {
	db                *sql.DB
	verifier          invitation.Verifier
	origin, acr       string
	head              supportstatusauthority.EpochHead
	configs, policies map[string]*ecdsa.PublicKey
}

func (*RouteDiagnosticResultReader) String() string     { return "RouteResultReader([redacted])" }
func (r *RouteDiagnosticResultReader) GoString() string { return r.String() }

func NewRouteDiagnosticResultReader(ctx context.Context, c *ConfigurationControl, head supportstatusauthority.EpochHead,
	configRoots, policyRoots map[string]*ecdsa.PublicKey) (*RouteDiagnosticResultReader, error) {
	configs, policies, err := policy.CopySupportArchiveRoots(configRoots, policyRoots)
	if err != nil || ctx == nil || ctx.Err() != nil || c == nil || c.Store == nil || c.Store.DB == nil || c.Verifier == nil || head == nil || c.AssuranceACR == "" {
		return nil, enrollment.ErrDenied
	}
	u, err := url.Parse(c.Origin)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.ForceQuery {
		return nil, enrollment.ErrDenied
	}
	r := &RouteDiagnosticResultReader{c.Store.DB, c.Verifier, c.Origin, c.AssuranceACR, head, configs, policies}
	if err = r.CheckRuntime(ctx); err != nil {
		return nil, err
	}
	return r, nil
}
func (r *RouteDiagnosticResultReader) CheckRuntime(ctx context.Context) error {
	if r == nil || r.db == nil || r.head == nil || ctx == nil {
		return enrollment.ErrDenied
	}
	bounded, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var safe bool
	err := r.db.QueryRowContext(bounded, `SELECT current_user='syn443_control_api' AND session_user=current_user
 AND NOT(role.rolsuper OR role.rolinherit OR role.rolbypassrls OR role.rolcreatedb OR role.rolcreaterole)
 AND NOT has_schema_privilege(current_user,'public','CREATE')
 AND NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=role.oid)
 AND NOT EXISTS(SELECT 1 FROM(VALUES
 ('public.managed_support_route_result_read(text,text,text,bigint,bigint,bigint,text,text)'),
 ('public.managed_support_route_result_fence(text,text,text,bigint,bigint,bigint)')) wanted(signature)
 LEFT JOIN pg_proc p ON p.oid=to_regprocedure(wanted.signature)
 WHERE p.oid IS NULL OR NOT p.prosecdef OR p.proowner<>(SELECT datdba FROM pg_database WHERE datname=current_database())
 OR p.proconfig IS DISTINCT FROM ARRAY['search_path=pg_catalog, pg_temp']::text[] OR NOT has_function_privilege(current_user,p.oid,'EXECUTE'))
 AND NOT has_function_privilege(current_user,'public.managed_support_route_result_locked(text,text,text,bigint,bigint,bigint)','EXECUTE')
 AND NOT has_function_privilege(current_user,'public.managed_support_route_result_reader_change()','EXECUTE')
 AND NOT EXISTS(SELECT 1 FROM(VALUES('commands'),('admissions'),('proofs'),('approvals'),('permits'),('deliveries'),('results'),('incarnations')) part(name)
 WHERE has_table_privilege(current_user,'public.managed_support_route_diagnostic_'||part.name,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
 OR has_any_column_privilege(current_user,'public.managed_support_route_diagnostic_'||part.name,'SELECT,INSERT,UPDATE,REFERENCES'))
 AND NOT has_table_privilege(current_user,'public.managed_support_route_result_readers','SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
 AND NOT has_any_column_privilege(current_user,'public.managed_support_route_result_readers','SELECT,INSERT,UPDATE,REFERENCES')
 AND NOT has_sequence_privilege(current_user,'public.managed_support_route_result_reader_sequence','USAGE,SELECT,UPDATE')
 AND NOT has_sequence_privilege(current_user,'public.managed_support_route_diagnostic_incarnation_sequence','USAGE,SELECT,UPDATE')
 FROM pg_roles role WHERE role.rolname=current_user`).Scan(&safe)
	if err != nil || !safe {
		return enrollment.ErrDenied
	}
	_, err = readSupportStatusEpoch(bounded, r.head)
	return err
}

type routeResultRecord struct {
	command, approval, permit, result, receipt, bounds     []byte
	actor, custody                                         string
	original, reader, retained, accepted, admission, until int64
	count                                                  int
}

func (r *routeResultRecord) clear() {
	clear(r.command)
	clear(r.approval)
	clear(r.permit)
	clear(r.result)
	clear(r.receipt)
	clear(r.bounds)
}
func (routeResultRecord) String() string     { return "RouteResultCustody([redacted])" }
func (r routeResultRecord) GoString() string { return r.String() }

type routeResultScope struct {
	actor, request, device, id, jkt, jti string
	epoch, anchor, until                 int64
}

func (s routeResultScope) String() string   { return "RouteResultScope([redacted])" }
func (s routeResultScope) GoString() string { return s.String() }

func routeResultReadSQL(ctx context.Context, tx *sql.Tx, s routeResultScope, consume bool) (routeResultRecord, error) {
	var r routeResultRecord
	args := []any{s.actor, s.device, s.id, s.epoch, s.anchor, s.until}
	query := `SELECT command,approval,permit,result,receipt,requester,request_incarnation,reader_incarnation,check_count,
 retained_until_ms,accepted_at_ms,admission_until_ms,authority_until_ms,custody_hash,original_bounds FROM public.managed_support_route_result_fence($1,$2,$3,$4,$5,$6)`
	if consume {
		query = `SELECT command,approval,permit,result,receipt,requester,request_incarnation,reader_incarnation,check_count,
 retained_until_ms,accepted_at_ms,admission_until_ms,authority_until_ms,custody_hash,original_bounds FROM public.managed_support_route_result_read($1,$2,$3,$4,$5,$6,$7,$8)`
		args = append(args, s.jkt, s.jti)
	}
	err := tx.QueryRowContext(ctx, query, args...).Scan(&r.command, &r.approval, &r.permit, &r.result, &r.receipt, &r.actor, &r.original, &r.reader, &r.count,
		&r.retained, &r.accepted, &r.admission, &r.until, &r.custody, &r.bounds)
	if err != nil {
		r.clear()
		return routeResultRecord{}, supportStatusAdmissionError(err)
	}
	if len(r.command) > contract.MaxDocumentBytes || len(r.approval) > contract.MaxSignedBytes || len(r.permit) > contract.MaxSignedBytes || len(r.result) > contract.MaxDocumentBytes || len(r.receipt) > contract.MaxDocumentBytes || len(r.bounds) > 256 || !routeDiagnosticDigest(r.custody) {
		r.clear()
		return routeResultRecord{}, enrollment.ErrDenied
	}
	return r, nil
}
func sameRouteResultRecord(a, b routeResultRecord) bool {
	return a.custody == b.custody && a.reader == b.reader && a.original == b.original && a.retained == b.retained && a.accepted == b.accepted && a.actor == b.actor &&
		bytes.Equal(a.command, b.command) && bytes.Equal(a.approval, b.approval) && bytes.Equal(a.permit, b.permit) && bytes.Equal(a.result, b.result) && bytes.Equal(a.receipt, b.receipt) && bytes.Equal(a.bounds, b.bounds) && a.count == b.count && a.admission == b.admission
}

func (r *RouteDiagnosticResultReader) verifyStored(v routeResultRecord, s routeResultScope) (contract.RetainedResultView, error) {
	zero := contract.RetainedResultView{}
	c, err := contract.DecodeCommand(v.command)
	receipt, re := contract.DecodeDeviceReceipt(v.receipt)
	canonical, ce := policy.Canonical(v.command)
	wire, we := policy.Canonical(v.receipt)
	var times []int64
	if err != nil || re != nil || ce != nil || we != nil || !bytes.Equal(canonical, v.command) || !bytes.Equal(wire, v.receipt) ||
		c.CommandID != s.id || c.TargetDevice != s.device || c.SecurityEpoch != s.epoch || receipt.AcceptedAtMs != v.accepted || v.count < 1 || v.count > 4 ||
		v.original < 1 || v.reader < 1 || !routeDiagnosticDigest(v.actor) || json.Unmarshal(v.bounds, &times) != nil || len(times) != 6 {
		return zero, enrollment.ErrDenied
	}
	// Only first immutable custody supplies these HISTORICAL bounds. Current
	// authority is independently locked by SQL and is never inferred from them.
	historical := contract.LiveBinding{ReconnectBinding: supportstatus.ReconnectBinding{TargetDevice: c.TargetDevice, KeyThumbprint: c.KeyThumbprint,
		AuthorizationBinding: c.AuthorizationBinding, SecurityEpoch: c.SecurityEpoch, RevocationFloor: c.RevocationFloor, UntilMs: v.admission}, RouteRef: c.RouteRef, CheckCount: v.count}
	operator := contract.OperatorBinding{RequesterHash: v.actor, GrantIncarnation: v.original, UntilMs: v.admission}
	p, err := policy.VerifySupportRouteDiagnosticPermit(string(v.permit), string(v.approval), c, historical, operator, r.configs, r.policies, time.UnixMilli(v.accepted))
	result, de := contract.DecodeResult(v.result)
	if err != nil || de != nil || receipt.MatchVerifiedResult(v.result, p, identity.Hash(v.permit), v.count, v.accepted) != nil ||
		times[0] < c.RequestedAtMs || times[1] < times[0] || times[3] != p.IssuedAtMs || times[4] != p.ExpiresAtMs || times[5] < p.IssuedAtMs || times[5] > v.accepted {
		return zero, enrollment.ErrDenied
	}
	// Signature was verified above; compare that same compact's closed timestamp
	// claims with the persisted first audit timestamps, not a newly issued token.
	parts := strings.Split(string(v.approval), ".")
	if len(parts) != 3 {
		return zero, enrollment.ErrDenied
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(parts[1])
	if err != nil {
		return zero, enrollment.ErrDenied
	}
	defer clear(raw)
	approval, err := contract.DecodeApprovalClaims(raw)
	if err != nil || approval.ApprovedAtMs != times[1] || approval.ExpiresAtMs != times[2] {
		return zero, enrollment.ErrDenied
	}
	return contract.ProjectRetainedResult(c, result, receipt, v.retained)
}

// Read consumes the exact current DPoP once and audits one authorized read
// attempt before any projection is released. A fresh reader transaction then
// fences grant reincarnation/head changes. A denied late response can therefore
// have an immutable allowed-attempt audit, but never a false delivery claim.
func (r *RouteDiagnosticResultReader) Read(ctx context.Context, receipt invitation.Receipt, now time.Time) (contract.RetainedResultView, error) {
	return r.read(ctx, receipt, now, false, nil)
}

func (r *RouteDiagnosticResultReader) read(ctx context.Context, receipt invitation.Receipt, now time.Time, transport bool, release catalog.RouteDiagnosticResultRelease) (contract.RetainedResultView, error) {
	zero := contract.RetainedResultView{}
	if r == nil || r.db == nil || r.verifier == nil || r.head == nil || len(r.configs) == 0 || len(r.policies) == 0 || ctx == nil || ctx.Err() != nil || now.Before(time.UnixMilli(1)) || now.After(time.UnixMilli(contract.MaxInteger-5000)) {
		return zero, enrollment.ErrDenied
	}
	bounded, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	started := time.Now()
	current := func() time.Time { return now.Add(time.Since(started)) }
	receipt.Body = bytes.Clone(receipt.Body)
	defer clear(receipt.Body)
	uri := r.origin + "/v1/control/action"
	if transport {
		uri = r.origin + contract.ResultReadPath
	}
	var envelope invitation.Envelope
	if len(receipt.Body) > 4096 || identity.DecodeConfiguration(receipt.Body, &envelope) != nil || envelope.Version != 1 || envelope.Action != contract.ReadResultGrant ||
		!configurationRequestID.MatchString(envelope.RequestID) || receipt.URI != uri || receipt.AcceptedAt < 1 || receipt.AcceptedAt > now.Unix() || receipt.AcceptedAt <= now.Unix()-180 || len(receipt.Token) < 24 || len(receipt.Token) > 16384 {
		return zero, enrollment.ErrDenied
	}
	canonical, err := policy.Canonical(receipt.Body)
	if err != nil || !bytes.Equal(canonical, receipt.Body) {
		return zero, enrollment.ErrDenied
	}
	request, err := contract.DecodeResultReadRequest(envelope.Payload)
	if err != nil {
		return zero, enrollment.ErrDenied
	}
	actor, _, principalUntil, err := verifyConfigurationReceiptPrincipal(bounded, r.verifier, receipt, envelope, r.acr, current(), true)
	if err != nil {
		if transport && !errors.Is(err, errConfigurationReauthentication) {
			return zero, catalog.ErrRouteResultAuthentication
		}
		return zero, err
	}
	proof, err := identity.VerifyProof(receipt.Proof, identity.ProofContext{Method: "POST", URI: receipt.URI, Token: receipt.Token, BodyHash: identity.Hash(receipt.Body), Now: current()})
	if err != nil || !routeDiagnosticDigest(actor) || principalUntil < 1 || principalUntil > contract.MaxInteger/1000 {
		if transport {
			return zero, catalog.ErrRouteResultAuthentication
		}
		return zero, enrollment.ErrDenied
	}
	epoch, err := readSupportStatusEpoch(bounded, r.head)
	if err != nil {
		if transport {
			return zero, enrollment.ErrUnavailable
		}
		return zero, err
	}
	s := routeResultScope{actor: actor, request: envelope.RequestID, device: request.TargetDevice, id: request.CommandID, jkt: proof.Thumbprint, jti: proof.Claims.Jti,
		epoch: epoch, until: min(principalUntil*1000, now.UnixMilli()+5000, (proof.Claims.Iat+61)*1000)}
	tx, err := r.db.BeginTx(bounded, nil)
	if err != nil {
		return zero, enrollment.ErrUnavailable
	}
	defer tx.Rollback()
	s.anchor = current().UnixMilli()
	if s.until <= s.anchor {
		return zero, enrollment.ErrDenied
	}
	first, err := routeResultReadSQL(bounded, tx, s, true)
	if err != nil {
		return zero, err
	}
	defer first.clear()
	view, err := r.verifyStored(first, s)
	if err != nil {
		return zero, err
	}
	cutoff := min(s.until, first.until)
	live := func() bool { return bounded.Err() == nil && current().UnixMilli() < cutoff }
	if !live() {
		return zero, enrollment.ErrDenied
	}
	viewWire, _ := json.Marshal(view)
	viewWire, err = policy.Canonical(viewWire)
	if err != nil {
		return zero, enrollment.ErrUnavailable
	}
	_, err = tx.ExecContext(bounded, `INSERT INTO public.catalog_audit(actor,action,target,request_id,observed_at,before_hash,after_hash,outcome)
 VALUES($1,'support.route-diagnostic.result.read',$2,$3,$4,$5,$6,'allowed')`, s.actor, s.device, s.request, current().Unix(), identity.Hash(first.result), identity.Hash(viewWire))
	if err != nil {
		return zero, enrollment.ErrUnavailable
	}
	again, err := routeResultReadSQL(bounded, tx, s, false)
	defer again.clear()
	if err != nil || !sameRouteResultRecord(first, again) || !live() {
		return zero, enrollment.ErrDenied
	}
	cutoff = min(cutoff, again.until)
	after, err := readSupportStatusEpoch(bounded, r.head)
	if err != nil && transport {
		return zero, enrollment.ErrUnavailable
	}
	if err != nil || after != epoch || !live() {
		return zero, enrollment.ErrDenied
	}
	if tx.Commit() != nil {
		return zero, enrollment.ErrUnavailable
	}
	after, err = readSupportStatusEpoch(bounded, r.head)
	if err != nil || after != epoch || !live() {
		return zero, enrollment.ErrUnavailable
	}
	fresh, err := r.db.BeginTx(bounded, nil)
	if err != nil {
		return zero, enrollment.ErrUnavailable
	}
	defer fresh.Rollback()
	freshScope := s
	freshScope.anchor = current().UnixMilli()
	final, err := routeResultReadSQL(bounded, fresh, freshScope, false)
	defer final.clear()
	if err != nil || !sameRouteResultRecord(first, final) || !live() {
		return zero, enrollment.ErrUnavailable
	}
	cutoff = min(cutoff, final.until)
	after, err = readSupportStatusEpoch(bounded, r.head)
	if err != nil || after != epoch || !live() {
		return zero, enrollment.ErrUnavailable
	}
	if release != nil {
		remaining := time.Duration(cutoff-current().UnixMilli()) * time.Millisecond
		if remaining <= 0 || !live() {
			return zero, enrollment.ErrUnavailable
		}
		deadline := time.Now().Add(remaining)
		if outer, ok := bounded.Deadline(); ok && outer.Before(deadline) {
			deadline = outer
		}
		delivery, stop := context.WithDeadline(bounded, deadline)
		defer stop()
		if release(delivery, view, deadline) != nil {
			return zero, enrollment.ErrUnavailable
		}
	}
	// Keep the final authority locks until the return boundary. This read-only
	// transaction has no proof/audit mutation and is rolled back on return.
	return view, nil
}
