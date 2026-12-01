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
	"github.com/nd4y/syn443-control-plane/internal/supportdiagnostic/contract"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusauthority"
)

//go:embed support_route_diagnostic_config_worker.sql
var routeDiagnosticConfigSchema string

// RouteDiagnosticActivationEvidence contains only the exact nonsecret tuple
// locked by SQL. It contains neither enrollment ciphertext nor its key.
type RouteDiagnosticActivationEvidence struct {
	Command                                   contract.Command
	Authority                                 supportstatus.ReconnectBinding
	EnvelopeHash                              string
	Generation, ActivatedAtMs, OfflineUntilMs int64
	CheckCount                                int
}

func (RouteDiagnosticActivationEvidence) String() string {
	return "RouteActivationEvidence([redacted])"
}
func (v RouteDiagnosticActivationEvidence) GoString() string { return v.String() }

// RouteDiagnosticActivationVerifier is an independently authorized capability.
// It must retrieve/open its own exact publication and verify its POLICY signer,
// holder, recorded envelope hash/activation and complete assigned check profile.
// It returns only a bound LiveBinding, obeys ctx, and retains/logs no input.
// The caller holds authority/command locks. An adapter must return or cancel
// without acquiring incompatible locks or waiting for this transaction.
// There is deliberately no production implementation or fallback here.
type RouteDiagnosticActivationVerifier interface {
	VerifyRouteDiagnosticActivation(context.Context, RouteDiagnosticActivationEvidence, time.Time) (contract.LiveBinding, error)
}

type RouteDiagnosticConfigApprover struct {
	p          *ConfigurationPublisher
	head       supportstatusauthority.EpochHead
	activation RouteDiagnosticActivationVerifier
}

func (*RouteDiagnosticConfigApprover) String() string {
	return "RouteDiagnosticConfigApprover([redacted])"
}
func (s *RouteDiagnosticConfigApprover) GoString() string { return s.String() }

// NewRouteDiagnosticConfigApprover binds an explicit restricted CONFIG
// component. It does not install SQL, register a loop or accept a POLICY signer.
func NewRouteDiagnosticConfigApprover(ctx context.Context, p *ConfigurationPublisher, head supportstatusauthority.EpochHead,
	activation RouteDiagnosticActivationVerifier) (*RouteDiagnosticConfigApprover, error) {
	if p == nil || p.Store == nil || p.Store.DB == nil || p.Verifier == nil || len(p.Roots) == 0 || len(p.Roots) > 16 || activation == nil || head == nil {
		return nil, enrollment.ErrDenied
	}
	if err := preflightSupportWorker(ctx, p.Store.DB, head, []string{
		"public.managed_support_route_config_candidates(bigint,bigint)",
		"public.managed_support_route_config_fence(text,text,text,bytea,text,bigint,bigint,bigint,bigint,text,text,bigint,bigint)",
		"public.managed_support_route_config_record(text,text,text,bytea,text,bigint,bigint,bigint,bigint,text,text,bigint,bigint,text,bigint,bigint,bigint,bigint,bytea)",
	}, []string{"public.managed_support_route_control_authority(text,text,bigint,bigint,bigint)",
		"public.managed_support_route_control_scope(text,text,text,bytea,text,bigint,bigint,bigint,bigint)"}, []string{
		"public.managed_support_route_diagnostic_commands", "public.managed_support_route_diagnostic_admissions",
		"public.managed_support_route_diagnostic_proofs", "public.managed_support_route_diagnostic_approvals",
		"public.managed_support_route_diagnostic_permits", "public.managed_support_route_diagnostic_incarnations",
		"public.managed_support_route_diagnostic_deliveries", "public.managed_support_route_diagnostic_results",
	}); err != nil {
		return nil, err
	}
	return &RouteDiagnosticConfigApprover{p, head, activation}, nil
}

type routeConfigCandidate struct {
	raw, input, proof                       []byte
	actor, requestID, bodyHash, receiptHash string
	accepted, until, incarnation            int64
	command                                 contract.Command
}

func (v *routeConfigCandidate) clear()          { clear(v.raw); clear(v.input); clear(v.proof) }
func (routeConfigCandidate) String() string     { return "RouteConfigCandidate([redacted])" }
func (v routeConfigCandidate) GoString() string { return v.String() }

func readRouteConfigCandidate(rows *sql.Rows) (routeConfigCandidate, error) {
	var r routeConfigCandidate
	err := rows.Scan(&r.raw, &r.input, &r.actor, &r.requestID, &r.bodyHash, &r.receiptHash, &r.accepted, &r.until, &r.incarnation, &r.proof)
	if err != nil {
		r.clear()
		return routeConfigCandidate{}, enrollment.ErrUnavailable
	}
	c, err := contract.DecodeCommand(r.raw)
	input, ie := contract.DecodeRequest(r.input)
	canonical, ce := policy.Canonical(r.raw)
	canonicalInput, ci := policy.Canonical(r.input)
	if err != nil || ie != nil || ce != nil || ci != nil || !bytes.Equal(canonical, r.raw) || !bytes.Equal(canonicalInput, r.input) ||
		contract.ValidateCommandForRequest(c, input) != nil || c.CommandID != routeDiagnosticCommandID(r.actor, r.requestID) ||
		!routeDiagnosticDigest(r.actor) || !configurationRequestID.MatchString(r.requestID) || !routeDiagnosticDigest(r.bodyHash) ||
		r.accepted < 1 || r.accepted%1000 != 0 || r.accepted > c.RequestedAtMs || r.until <= c.RequestedAtMs || r.until > min(c.ExpiresAtMs, r.accepted+180000) ||
		r.incarnation < 1 || r.incarnation > contract.MaxInteger || len(r.proof) < 29 || len(r.proof) > maxSealedStatusAdmission || identity.Hash(r.proof) != r.receiptHash {
		r.clear()
		return routeConfigCandidate{}, enrollment.ErrDenied
	}
	r.command = c
	return r, nil
}

func (s *RouteDiagnosticConfigApprover) candidates(ctx context.Context, now time.Time) ([]routeConfigCandidate, error) {
	epoch, err := readSupportStatusEpoch(ctx, s.head)
	if err != nil {
		return nil, err
	}
	rows, err := s.p.Store.DB.QueryContext(ctx, `SELECT command,input,actor,request_id,body_hash,receipt_hash,admitted_at_ms,admission_until_ms,grant_incarnation,receipt
 FROM public.managed_support_route_config_candidates($1,$2)`, epoch, now.UnixMilli())
	if err != nil {
		return nil, supportStatusConfigSQLError(err)
	}
	defer rows.Close()
	var values []routeConfigCandidate
	keep := false
	defer func() {
		if !keep {
			for i := range values {
				values[i].clear()
			}
		}
	}()
	for rows.Next() {
		if len(values) >= 4 {
			return nil, enrollment.ErrUnavailable
		}
		r, err := readRouteConfigCandidate(rows)
		if err != nil {
			return nil, err
		}
		values = append(values, r)
	}
	if err := rows.Err(); err != nil {
		return nil, enrollment.ErrUnavailable
	}
	keep = true
	return values, nil
}

// RunOnce consumes at most four original admissions within one bounded step.
// Expired/revoked pending proofs are not deleted or renewed by this component.
func (s *RouteDiagnosticConfigApprover) RunOnce(ctx context.Context, now time.Time) error {
	if s == nil || s.p == nil || s.activation == nil || ctx == nil || ctx.Err() != nil || now.Before(time.UnixMilli(1)) || now.After(time.UnixMilli(contract.MaxInteger-900000)) {
		return enrollment.ErrDenied
	}
	step, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	started := time.Now()
	current := func() time.Time { return now.Add(time.Since(started)) }
	if err := ConfigurationRuntimeRole(step, s.p.Store.DB, true); err != nil {
		return err
	}
	values, err := s.candidates(step, current())
	if err != nil {
		return err
	}
	defer func() {
		for i := range values {
			values[i].clear()
		}
	}()
	for _, candidate := range values {
		if _, err := s.approve(step, candidate, current); err != nil && !errors.Is(err, enrollment.ErrDenied) {
			return err
		}
	}
	return nil
}

type routeConfigFence struct {
	until, offline, generation, activated int64
	envelopeHash                          string
	count                                 int
	compact                               []byte
	hash                                  string
	approved, expires                     int64
}

type RouteDiagnosticApprovalView struct {
	ApprovalHash              string
	ApprovedAtMs, ExpiresAtMs int64
}

func (RouteDiagnosticApprovalView) String() string     { return "RouteDiagnosticApproval([redacted])" }
func (v RouteDiagnosticApprovalView) GoString() string { return v.String() }

func (r routeConfigCandidate) args(scope RouteDiagnosticOperatorScope, anchor time.Time) []any {
	return []any{scope.Actor, scope.RequestID, scope.Device, r.input, scope.BodyHash, r.accepted, scope.PrincipalUntilMs, r.command.SecurityEpoch,
		anchor.UnixMilli(), identity.Hash(r.raw), r.receiptHash, r.incarnation, r.until}
}

func (s *RouteDiagnosticConfigApprover) fence(ctx context.Context, tx *sql.Tx, r routeConfigCandidate, scope RouteDiagnosticOperatorScope, anchor time.Time) (routeConfigFence, error) {
	var f routeConfigFence
	epoch, err := readSupportStatusEpoch(ctx, s.head)
	if err != nil || epoch != r.command.SecurityEpoch {
		return f, enrollment.ErrDenied
	}
	err = tx.QueryRowContext(ctx, `SELECT authority_until_ms,offline_until_ms,activation_hash,activation_generation,activation_at_ms,check_count,approval,approval_hash,approved_at_ms,expires_at_ms
 FROM public.managed_support_route_config_fence($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`, r.args(scope, anchor)...).
		Scan(&f.until, &f.offline, &f.envelopeHash, &f.generation, &f.activated, &f.count, &f.compact, &f.hash, &f.approved, &f.expires)
	if err != nil {
		clear(f.compact)
		return routeConfigFence{}, supportStatusConfigSQLError(err)
	}
	return f, nil
}

func (s *RouteDiagnosticConfigApprover) activationBinding(ctx context.Context, r routeConfigCandidate, f routeConfigFence, current func() time.Time) (contract.LiveBinding, error) {
	c := r.command
	if f.until > min(r.until, c.ExpiresAtMs) {
		return contract.LiveBinding{}, enrollment.ErrDenied
	}
	e := RouteDiagnosticActivationEvidence{Command: c, Authority: supportstatus.ReconnectBinding{TargetDevice: c.TargetDevice, KeyThumbprint: c.KeyThumbprint, AuthorizationBinding: c.AuthorizationBinding, SecurityEpoch: c.SecurityEpoch, RevocationFloor: c.RevocationFloor, UntilMs: f.until},
		EnvelopeHash: f.envelopeHash, Generation: f.generation, ActivatedAtMs: f.activated, OfflineUntilMs: f.offline, CheckCount: f.count}
	return verifyRouteDiagnosticActivation(ctx, s.activation, e, current)
}

// Shared comparison/timeout only. The caller supplies the independently locked
// nonsecret evidence and retains its original authority/command deadline.
func verifyRouteDiagnosticActivation(ctx context.Context, verifier RouteDiagnosticActivationVerifier, e RouteDiagnosticActivationEvidence, current func() time.Time) (contract.LiveBinding, error) {
	if ctx == nil || ctx.Err() != nil || verifier == nil || current == nil || e.Authority.UntilMs <= current().UnixMilli() ||
		e.OfflineUntilMs < e.Authority.UntilMs || e.OfflineUntilMs > contract.MaxInteger || !routeDiagnosticDigest(e.EnvelopeHash) ||
		e.Generation < 1 || e.Generation > contract.MaxInteger || e.ActivatedAtMs < 1 || e.ActivatedAtMs > current().UnixMilli() || e.CheckCount < 1 || e.CheckCount > 4 {
		return contract.LiveBinding{}, enrollment.ErrDenied
	}
	check, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	live, err := verifier.VerifyRouteDiagnosticActivation(check, e, current())
	if err != nil || check.Err() != nil {
		return contract.LiveBinding{}, enrollment.ErrUnavailable
	}
	expected := e.Authority
	expected.UntilMs = live.UntilMs
	if live.ReconnectBinding != expected || live.RouteRef != e.Command.RouteRef || live.CheckCount != e.CheckCount || live.UntilMs <= current().UnixMilli() || live.UntilMs > e.Authority.UntilMs {
		return contract.LiveBinding{}, enrollment.ErrDenied
	}
	return live, nil
}

func (s *RouteDiagnosticConfigApprover) approve(ctx context.Context, r routeConfigCandidate, current func() time.Time) (RouteDiagnosticApprovalView, error) {
	zero := RouteDiagnosticApprovalView{}
	if s == nil || s.p == nil || s.p.Store == nil || s.activation == nil || current == nil || ctx == nil || ctx.Err() != nil {
		return zero, enrollment.ErrDenied
	}
	// The only decrypted bytes owned by CONFIG are its original admission.
	// OIDC/DPoP/MFA verification happens before any SQL transaction is opened.
	raw, err := s.p.Store.Open(r.proof, routeDiagnosticAdmissionAAD(r.command.CommandID))
	defer clear(raw)
	if err != nil || len(raw) == 0 || len(raw) > maxSealedStatusAdmission-28 {
		return zero, enrollment.ErrDenied
	}
	var receipt invitation.Receipt
	if identity.DecodeConfiguration(raw, &receipt) != nil {
		return zero, enrollment.ErrDenied
	}
	defer clear(receipt.Body)
	scope, err := verifyRouteDiagnosticOperator(ctx, s.p.Verifier, receipt, s.p.Origin, s.p.AssuranceACR, current())
	if err != nil || scope.CommandID != r.command.CommandID || scope.Actor != r.actor || scope.RequestID != r.requestID || scope.AcceptedAtMs != r.accepted || scope.BodyHash != r.bodyHash ||
		scope.PayloadHash != identity.Hash(r.input) || !bytes.Equal(routeDiagnosticInput(scope), r.input) || r.until > scope.PrincipalUntilMs || identity.Hash(r.proof) != r.receiptHash {
		return zero, enrollment.ErrDenied
	}
	tx, err := s.p.Store.DB.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return zero, enrollment.ErrUnavailable
	}
	defer tx.Rollback()
	anchor := current()
	first, err := s.fence(ctx, tx, r, scope, anchor)
	defer clear(first.compact)
	if err != nil {
		return zero, err
	}
	live, err := s.activationBinding(ctx, r, first, current)
	if err != nil {
		return zero, err
	}
	operator := contract.OperatorBinding{RequesterHash: r.actor, GrantIncarnation: r.incarnation, UntilMs: min(live.UntilMs, r.until, scope.PrincipalUntilMs)}
	compact := string(first.compact)
	created := compact == ""
	if created {
		compact, err = policy.IssueSupportRouteDiagnosticApproval(r.command, operator, s.p.KeyID, s.p.Key, current())
		if err != nil {
			return zero, enrollment.ErrDenied
		}
	}
	claims, err := policy.VerifySupportRouteDiagnosticApproval(compact, r.command, operator, s.p.Roots, current())
	if err != nil {
		return zero, enrollment.ErrDenied
	}
	view := RouteDiagnosticApprovalView{identity.Hash([]byte(compact)), claims.ApprovedAtMs, claims.ExpiresAtMs}
	if !created && (view.ApprovalHash != first.hash || view.ApprovedAtMs != first.approved || view.ExpiresAtMs != first.expires) {
		return zero, enrollment.ErrDenied
	}
	if created {
		args := append(r.args(scope, anchor), first.envelopeHash, first.generation, live.UntilMs, view.ApprovedAtMs, view.ExpiresAtMs, []byte(compact))
		var saved bool
		err = tx.QueryRowContext(ctx, `SELECT public.managed_support_route_config_record($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19)`, args...).Scan(&saved)
		if err != nil {
			return zero, supportStatusConfigSQLError(err)
		}
		if !saved {
			return zero, enrollment.ErrUnavailable
		}
	}
	validate := func(f routeConfigFence) error {
		live, err := s.activationBinding(ctx, r, f, current)
		if err != nil {
			return err
		}
		bound := operator
		bound.UntilMs = min(bound.UntilMs, live.UntilMs)
		if f.hash != view.ApprovalHash || !bytes.Equal(f.compact, []byte(compact)) || f.approved != view.ApprovedAtMs || f.expires != view.ExpiresAtMs {
			return enrollment.ErrDenied
		}
		if _, err = policy.VerifySupportRouteDiagnosticApproval(compact, r.command, bound, s.p.Roots, current()); err != nil || ctx.Err() != nil {
			return enrollment.ErrDenied
		}
		return nil
	}
	final, err := s.fence(ctx, tx, r, scope, anchor)
	defer clear(final.compact)
	if err != nil {
		return zero, err
	}
	if err = validate(final); err != nil {
		return zero, err
	}
	if tx.Commit() != nil {
		return zero, enrollment.ErrUnavailable
	}
	// A durable first approval is not permission to project stale success.
	fresh, err := s.p.Store.DB.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return zero, enrollment.ErrUnavailable
	}
	defer fresh.Rollback()
	last, err := s.fence(ctx, fresh, r, scope, current())
	defer clear(last.compact)
	if err != nil || validate(last) != nil {
		return zero, enrollment.ErrUnavailable
	}
	epoch, err := readSupportStatusEpoch(ctx, s.head)
	if err != nil || epoch != r.command.SecurityEpoch || current().UnixMilli() >= min(operator.UntilMs, view.ExpiresAtMs) || ctx.Err() != nil {
		return zero, enrollment.ErrUnavailable
	}
	return view, nil
}
