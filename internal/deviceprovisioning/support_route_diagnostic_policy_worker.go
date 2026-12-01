package deviceprovisioning

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"database/sql"
	_ "embed"
	"math/big"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/nd4y/syn443-control-plane/internal/supportdiagnostic/contract"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusauthority"
)

//go:embed support_route_diagnostic_policy_worker.sql
var routeDiagnosticPolicySchema string

// RouteDiagnosticPolicyIssuer owns no CONFIG key or ciphertext opener. The
// separately authorized verifier retrieves its own exact active publication.
// Construction checks existing runtime privileges; it installs/schedules nothing.
type RouteDiagnosticPolicyIssuer struct {
	db                       *sql.DB
	head                     supportstatusauthority.EpochHead
	activation               RouteDiagnosticActivationVerifier
	configRoots, policyRoots map[string]*ecdsa.PublicKey
	kid                      string
	key                      *ecdsa.PrivateKey
}

func (*RouteDiagnosticPolicyIssuer) String() string     { return "RouteDiagnosticPolicyIssuer([redacted])" }
func (p *RouteDiagnosticPolicyIssuer) GoString() string { return p.String() }

func NewRouteDiagnosticPolicyIssuer(ctx context.Context, db *sql.DB, head supportstatusauthority.EpochHead,
	activation RouteDiagnosticActivationVerifier, kid string, key *ecdsa.PrivateKey,
	configRoots, policyRoots map[string]*ecdsa.PublicKey) (*RouteDiagnosticPolicyIssuer, error) {
	configs, policies, err := policy.CopySupportArchiveRoots(configRoots, policyRoots)
	if err != nil || db == nil || head == nil || activation == nil || !configurationObjectID.MatchString(kid) || key == nil || key.D == nil ||
		!validReconnectPolicyPublicKey(&key.PublicKey) || !validReconnectPolicyPublicKey(policies[kid]) || !key.PublicKey.Equal(policies[kid]) ||
		key.D.Sign() <= 0 || key.D.Cmp(elliptic.P256().Params().N) >= 0 {
		return nil, enrollment.ErrDenied
	}
	x, y := elliptic.P256().ScalarBaseMult(key.D.Bytes())
	if x.Cmp(key.X) != 0 || y.Cmp(key.Y) != 0 {
		return nil, enrollment.ErrDenied
	}
	p := &RouteDiagnosticPolicyIssuer{db: db, head: head, activation: activation, kid: kid,
		key: &ecdsa.PrivateKey{PublicKey: *policies[kid], D: new(big.Int).Set(key.D)}, configRoots: configs, policyRoots: policies}
	if err = p.CheckRuntime(ctx); err != nil {
		return nil, err
	}
	return p, nil
}

func (p *RouteDiagnosticPolicyIssuer) CheckRuntime(ctx context.Context) error {
	if p == nil || p.activation == nil {
		return enrollment.ErrDenied
	}
	return preflightSupportWorker(ctx, p.db, p.head, []string{
		"public.managed_support_route_policy_candidate(bigint,bigint)",
		"public.managed_support_route_policy_fence(text,bigint,bigint)",
		"public.managed_support_route_policy_record(text,bigint,bigint,text,text,text,bigint,bigint,bytea,bigint,bigint)",
	}, []string{"public.managed_support_route_control_authority(text,text,bigint,bigint,bigint)",
		"public.managed_support_route_control_scope(text,text,text,bytea,text,bigint,bigint,bigint,bigint)"}, []string{
		"public.managed_support_route_diagnostic_commands", "public.managed_support_route_diagnostic_admissions", "public.managed_support_route_diagnostic_proofs",
		"public.managed_support_route_diagnostic_approvals", "public.managed_support_route_diagnostic_permits", "public.managed_support_route_diagnostic_incarnations",
		"public.managed_support_route_diagnostic_deliveries", "public.managed_support_route_diagnostic_results",
	})
}

type routePolicyRecord struct {
	raw, input, approval, permit                                                []byte
	actor, requestID, requestHash, approvalHash, permitHash, permitApprovalHash string
	incarnation, admissionUntil, approved, approvalUntil, issued, permitUntil   int64
	until, offline, generation, activated                                       int64
	envelopeHash                                                                string
	count                                                                       int
	command                                                                     contract.Command
}

func (r *routePolicyRecord) clear()          { clear(r.raw); clear(r.input); clear(r.approval); clear(r.permit) }
func (routePolicyRecord) String() string     { return "RoutePolicyRecord([redacted])" }
func (r routePolicyRecord) GoString() string { return r.String() }

func (r *routePolicyRecord) decode(id string) error {
	c, err := contract.DecodeCommand(r.raw)
	input, ie := contract.DecodeRequest(r.input)
	canonical, ce := policy.Canonical(r.raw)
	canonicalInput, ci := policy.Canonical(r.input)
	if err != nil || ie != nil || ce != nil || ci != nil || !bytes.Equal(canonical, r.raw) || !bytes.Equal(canonicalInput, r.input) ||
		contract.ValidateCommandForRequest(c, input) != nil || c.CommandID != id || id != routeDiagnosticCommandID(r.actor, r.requestID) ||
		!routeDiagnosticDigest(r.actor) || !configurationRequestID.MatchString(r.requestID) || r.requestHash != identity.Hash(r.raw) ||
		r.incarnation < 1 || r.incarnation > contract.MaxInteger || r.admissionUntil <= c.RequestedAtMs || r.admissionUntil > min(c.ExpiresAtMs, c.RequestedAtMs+180000) ||
		len(r.approval) < 1 || len(r.approval) > contract.MaxSignedBytes || r.approvalHash != identity.Hash(r.approval) ||
		r.approved < c.RequestedAtMs || r.approvalUntil <= r.approved || r.approvalUntil > r.admissionUntil || r.until > min(r.admissionUntil, r.approvalUntil, c.ExpiresAtMs) {
		return enrollment.ErrDenied
	}
	if len(r.permit) == 0 {
		if r.permitHash != "" || r.permitApprovalHash != "" || r.issued != 0 || r.permitUntil != 0 {
			return enrollment.ErrDenied
		}
	} else if len(r.permit) > contract.MaxSignedBytes || r.permitHash != identity.Hash(r.permit) || r.permitApprovalHash != r.approvalHash ||
		r.issued < r.approved || r.issued-r.approved > 180000 || r.permitUntil <= r.issued || r.permitUntil > r.approvalUntil || r.until > r.permitUntil {
		return enrollment.ErrDenied
	}
	r.command = c
	return nil
}
func (p *RouteDiagnosticPolicyIssuer) fence(ctx context.Context, tx *sql.Tx, id string, epoch int64, anchor time.Time) (routePolicyRecord, error) {
	var r routePolicyRecord
	current, err := readSupportStatusEpoch(ctx, p.head)
	if err != nil || current != epoch {
		return r, enrollment.ErrDenied
	}
	err = tx.QueryRowContext(ctx, `SELECT command,input,actor,request_id,request_hash,grant_incarnation,admission_until_ms,
 approval,approval_hash,approved_at_ms,approval_until_ms,permit,permit_hash,permit_approval_hash,issued_at_ms,permit_until_ms,
 authority_until_ms,offline_until_ms,activation_hash,activation_generation,activation_at_ms,check_count
 FROM public.managed_support_route_policy_fence($1,$2,$3)`, id, epoch, anchor.UnixMilli()).Scan(
		&r.raw, &r.input, &r.actor, &r.requestID, &r.requestHash, &r.incarnation, &r.admissionUntil, &r.approval, &r.approvalHash, &r.approved, &r.approvalUntil,
		&r.permit, &r.permitHash, &r.permitApprovalHash, &r.issued, &r.permitUntil, &r.until, &r.offline, &r.envelopeHash, &r.generation, &r.activated, &r.count)
	if err != nil {
		r.clear()
		return routePolicyRecord{}, supportStatusConfigSQLError(err)
	}
	if err = r.decode(id); err != nil || r.command.SecurityEpoch != epoch {
		r.clear()
		return routePolicyRecord{}, enrollment.ErrDenied
	}
	return r, nil
}
func (p *RouteDiagnosticPolicyIssuer) active(ctx context.Context, r routePolicyRecord, current func() time.Time) (contract.LiveBinding, error) {
	c := r.command
	e := RouteDiagnosticActivationEvidence{Command: c, Authority: supportstatus.ReconnectBinding{TargetDevice: c.TargetDevice, KeyThumbprint: c.KeyThumbprint,
		AuthorizationBinding: c.AuthorizationBinding, SecurityEpoch: c.SecurityEpoch, RevocationFloor: c.RevocationFloor, UntilMs: r.until},
		EnvelopeHash: r.envelopeHash, Generation: r.generation, ActivatedAtMs: r.activated, OfflineUntilMs: r.offline, CheckCount: r.count}
	return verifyRouteDiagnosticActivation(ctx, p.activation, e, current)
}
func sameRoutePolicyOriginal(a, b routePolicyRecord) bool {
	return bytes.Equal(a.raw, b.raw) && bytes.Equal(a.input, b.input) && bytes.Equal(a.approval, b.approval) && a.actor == b.actor && a.requestID == b.requestID &&
		a.requestHash == b.requestHash && a.incarnation == b.incarnation && a.admissionUntil == b.admissionUntil && a.approvalHash == b.approvalHash &&
		a.approved == b.approved && a.approvalUntil == b.approvalUntil && a.envelopeHash == b.envelopeHash && a.generation == b.generation && a.activated == b.activated && a.offline == b.offline && a.count == b.count
}

// RunOnce creates at most one first permit. It neither delivers a command nor
// starts a probe; an empty/past/completed queue performs no signing or renewal.
func (p *RouteDiagnosticPolicyIssuer) RunOnce(ctx context.Context, now time.Time) (bool, error) {
	_, created, err := p.issue(ctx, "", now)
	return created, err
}

// Exact-ID replay is internal only. A new pass never selects an issued row.
func (p *RouteDiagnosticPolicyIssuer) issue(ctx context.Context, id string, now time.Time) (contract.DeviceOffer, bool, error) {
	zero := contract.DeviceOffer{}
	if p == nil || p.db == nil || p.head == nil || p.activation == nil || ctx == nil || ctx.Err() != nil || id != "" && !routeDiagnosticDigest(id) ||
		now.Before(time.UnixMilli(1)) || now.After(time.UnixMilli(contract.MaxInteger-900000)) {
		return zero, false, enrollment.ErrDenied
	}
	step, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	started := time.Now()
	current := func() time.Time { return now.Add(time.Since(started)) }
	if err := ConfigurationRuntimeRole(step, p.db, true); err != nil {
		return zero, false, err
	}
	epoch, err := readSupportStatusEpoch(step, p.head)
	if err != nil {
		return zero, false, err
	}
	tx, err := p.db.BeginTx(step, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return zero, false, enrollment.ErrUnavailable
	}
	defer tx.Rollback()
	anchor := current()
	if id == "" {
		var selected sql.NullString
		err = tx.QueryRowContext(step, `SELECT public.managed_support_route_policy_candidate($1,$2)`, epoch, anchor.UnixMilli()).Scan(&selected)
		if err != nil {
			return zero, false, supportStatusConfigSQLError(err)
		}
		if !selected.Valid {
			confirmed, e := readSupportStatusEpoch(step, p.head)
			if e != nil || confirmed != epoch || step.Err() != nil {
				return zero, false, enrollment.ErrUnavailable
			}
			return zero, false, nil
		}
		id = selected.String
	}
	first, err := p.fence(step, tx, id, epoch, anchor)
	defer first.clear()
	if err != nil {
		return zero, false, err
	}
	live, err := p.active(step, first, current)
	if err != nil {
		return zero, false, err
	}
	operator := contract.OperatorBinding{RequesterHash: first.actor, GrantIncarnation: first.incarnation, UntilMs: min(first.until, live.UntilMs)}
	approval, err := policy.VerifySupportRouteDiagnosticApproval(string(first.approval), first.command, operator, p.configRoots, current())
	if err != nil || approval.ApprovedAtMs != first.approved || approval.ExpiresAtMs != first.approvalUntil {
		return zero, false, enrollment.ErrDenied
	}
	compact := string(first.permit)
	created := len(first.permit) == 0
	if created {
		compact, err = policy.IssueSupportRouteDiagnosticPermit(first.command, string(first.approval), p.configRoots, live, operator, p.kid, p.key, current())
		if err != nil {
			return zero, false, enrollment.ErrDenied
		}
	}
	claims, err := policy.VerifySupportRouteDiagnosticPermit(compact, string(first.approval), first.command, live, operator, p.configRoots, p.policyRoots, current())
	if err != nil {
		return zero, false, enrollment.ErrDenied
	}
	hash := identity.Hash([]byte(compact))
	deadline := min(first.until, live.UntilMs, claims.ExpiresAtMs)
	if !created && (hash != first.permitHash || claims.IssuedAtMs != first.issued || claims.ExpiresAtMs != first.permitUntil) {
		return zero, false, enrollment.ErrDenied
	}
	if created {
		var saved bool
		err = tx.QueryRowContext(step, `SELECT public.managed_support_route_policy_record($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`, id, epoch, anchor.UnixMilli(), first.requestHash, first.approvalHash,
			first.envelopeHash, first.generation, live.UntilMs, []byte(compact), claims.IssuedAtMs, claims.ExpiresAtMs).Scan(&saved)
		if err != nil {
			return zero, false, supportStatusConfigSQLError(err)
		}
		if !saved {
			return zero, false, enrollment.ErrUnavailable
		}
	}
	validate := func(r routePolicyRecord) error {
		if !sameRoutePolicyOriginal(first, r) || !bytes.Equal(r.permit, []byte(compact)) || r.permitHash != hash || r.permitApprovalHash != first.approvalHash ||
			r.issued != claims.IssuedAtMs || r.permitUntil != claims.ExpiresAtMs || r.until < deadline {
			return enrollment.ErrDenied
		}
		live, err := p.active(step, r, current)
		if err != nil {
			return err
		}
		bound := operator
		bound.UntilMs = min(bound.UntilMs, live.UntilMs, r.until)
		if _, err = policy.VerifySupportRouteDiagnosticPermit(compact, string(r.approval), r.command, live, bound, p.configRoots, p.policyRoots, current()); err != nil || step.Err() != nil {
			return enrollment.ErrDenied
		}
		return nil
	}
	final, err := p.fence(step, tx, id, epoch, anchor)
	defer final.clear()
	if err != nil {
		return zero, false, err
	}
	if err = validate(final); err != nil {
		return zero, false, err
	}
	confirmed, err := readSupportStatusEpoch(step, p.head)
	if err != nil || confirmed != epoch || current().UnixMilli() >= deadline || step.Err() != nil {
		return zero, false, enrollment.ErrDenied
	}
	if tx.Commit() != nil {
		return zero, false, enrollment.ErrUnavailable
	}
	// Every projection after durable commit needs a fresh original SQL fence.
	post, err := p.db.BeginTx(step, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return zero, false, enrollment.ErrUnavailable
	}
	defer post.Rollback()
	after, err := p.fence(step, post, id, epoch, current())
	defer after.clear()
	if err != nil || validate(after) != nil {
		return zero, false, enrollment.ErrUnavailable
	}
	// Include completion of the second transaction in the projection deadline;
	// a deferred rollback must not release success after a late round trip.
	if post.Commit() != nil {
		return zero, false, enrollment.ErrUnavailable
	}
	confirmed, err = readSupportStatusEpoch(step, p.head)
	if err != nil || confirmed != epoch || current().UnixMilli() >= deadline || step.Err() != nil {
		return zero, false, enrollment.ErrUnavailable
	}
	return contract.DeviceOffer{Command: first.command, Permit: compact}, created, nil
}
