package deviceprovisioning

import (
	"context"
	"reflect"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/localtrial"
)

// LocalTrialPreparation is an internal bound on work after commit.
// The ID only locates a record. Each owner must prove current authority.
type LocalTrialPreparation struct {
	AdmissionID, ApprovalHash, PermitHash string `json:"-"`
	Epoch, UntilMs                        int64  `json:"-"`
}

func (LocalTrialPreparation) String() string     { return "LocalTrialPreparation([redacted])" }
func (v LocalTrialPreparation) GoString() string { return v.String() }

// LocalTrialPreparationStage returns readiness only. A deployment can place
// the two owners in separate workers. No signer is configured by default.
type LocalTrialPreparationStage interface {
	PrepareLocalTrial(context.Context, LocalTrialPreparation, time.Time) error
}

type localTrialPreparation struct {
	owner          *localTrialProtocolOwner
	config, policy LocalTrialPreparationStage
}

func distinctTrialStages(config, policy LocalTrialPreparationStage) bool {
	for _, stage := range []LocalTrialPreparationStage{config, policy} {
		if stage == nil || reflect.ValueOf(stage).Kind() != reflect.Pointer || reflect.ValueOf(stage).IsNil() {
			return false
		}
	}
	return reflect.ValueOf(config).Pointer() != reflect.ValueOf(policy).Pointer()
}

// InstallLocalTrialPreparation must be called during configuration of one
// installation, before serving. It cannot replace an installed pair.
func (c *ConfigurationControl) InstallLocalTrialPreparation(config, policy LocalTrialPreparationStage) error {
	if c == nil || c.localTrialPreparation != nil || !c.localTrialPreflight.matches(c) || !distinctTrialStages(config, policy) {
		return enrollment.ErrDenied
	}
	c.localTrialPreparation = &localTrialPreparation{owner: c.localTrialPreflight, config: config, policy: policy}
	return nil
}

// No caller context values (including request credentials) cross the owner
// boundary. Only cancellation, a deadline, commitments and clock are needed.
func runLocalTrialStage(parent context.Context, stage LocalTrialPreparationStage, request LocalTrialPreparation, now time.Time) error {
	if parent == nil || parent.Err() != nil || stage == nil || now.Before(time.UnixMilli(1)) || !now.Before(time.UnixMilli(localtrial.MaxInteger)) ||
		request.Epoch < 1 || request.Epoch > localtrial.MaxInteger || len(request.AdmissionID) != 43 || !archiveAdmissionDigest(request.AdmissionID) ||
		request.UntilMs > localtrial.MaxInteger || request.UntilMs <= now.UnixMilli() {
		return enrollment.ErrUnavailable
	}
	remaining := time.Duration(min(request.UntilMs-now.UnixMilli(), int64(9000))) * time.Millisecond
	cutoff := time.Now().Add(remaining)
	if until, ok := parent.Deadline(); ok && until.Before(cutoff) {
		cutoff = until
	}
	ctx, cancel := context.WithDeadline(context.Background(), cutoff)
	defer cancel()
	detach := context.AfterFunc(parent, cancel)
	defer detach()
	if parent.Err() != nil || ctx.Err() != nil || stage.PrepareLocalTrial(ctx, request, now) != nil || parent.Err() != nil || ctx.Err() != nil || !time.Now().Before(cutoff) {
		return enrollment.ErrUnavailable
	}
	return nil
}

type trialPreparationFence struct {
	actor, request, witness, device, owner string
}

func (trialPreparationFence) String() string     { return "trialPreparationFence([redacted])" }
func (v trialPreparationFence) GoString() string { return v.String() }

// Re-read the same committed evidence. A success callback alone cannot let
// POLICY run before CONFIG projection, or release a successful admission
// before issuance. The normal device read still verifies both signatures.

func (p *localTrialPreparation) fence(ctx context.Context, req LocalTrialPreparation, f trialPreparationFence, current func() time.Time) (LocalTrialPreparation, error) {
	var zero LocalTrialPreparation
	tx, err := p.owner.db.BeginTx(ctx, nil)
	if err != nil {
		return zero, enrollment.ErrUnavailable
	}
	defer tx.Rollback()
	now := current()
	var until int64
	err = tx.QueryRowContext(ctx, "SELECT public.managed_local_trial_admission_fence($1,$2,$3,$4)", req.AdmissionID, f.actor, req.Epoch, now.UnixMilli()).Scan(&until)
	if err != nil || until > localtrial.MaxInteger || min(until, req.UntilMs) <= current().UnixMilli() {
		return zero, enrollment.ErrUnavailable
	}
	evidence := enrollment.LocalTrialDeliveryRequest{WitnessID: f.witness, TargetDevice: f.device, Owner: f.owner}
	err = tx.QueryRowContext(ctx, `SELECT CASE WHEN octet_length(before_hash)=43 THEN before_hash ELSE '' END
 FROM public.catalog_audit WHERE action='configuration.local-trial.witness' AND request_id=$1 LIMIT 1`,
		f.witness).Scan(&evidence.BaselineEnvelopeHash)
	if err != nil {
		return zero, enrollment.ErrUnavailable
	}
	seen, err := localTrialRouteAudits(ctx, tx, evidence, f.actor, f.request, req.AdmissionID)
	if err != nil || (req.ApprovalHash != "" && req.ApprovalHash != seen.approval) || (req.PermitHash != "" && req.PermitHash != seen.permit) ||
		ctx.Err() != nil || tx.Commit() != nil {
		return zero, enrollment.ErrUnavailable
	}
	req.ApprovalHash, req.PermitHash = seen.approval, seen.permit
	req.UntilMs = min(until, req.UntilMs)
	return req, nil
}

func (p *localTrialPreparation) run(parent context.Context, c *ConfigurationControl, req LocalTrialPreparation, f trialPreparationFence, current func() time.Time) (int64, error) {
	if parent == nil || parent.Err() != nil || p == nil || c == nil || current == nil || !distinctTrialStages(p.config, p.policy) ||
		req.AdmissionID != identity.Hash([]byte(localtrial.Action+"\x00"+f.actor+"\x00"+f.request)) {
		return 0, enrollment.ErrUnavailable
	}
	ctx, cancel := context.WithTimeout(parent, 10*time.Second)
	defer cancel()
	first := current()
	if first.Before(time.UnixMilli(1)) || !first.Before(time.UnixMilli(localtrial.MaxInteger)) {
		return 0, enrollment.ErrUnavailable
	}
	last := first
	live := func() bool {
		if ctx.Err() != nil || c.localTrialPreparation != p || p.owner != c.localTrialPreflight || !p.owner.matches(c) {
			return false
		}
		epoch, err := localtrial.AdmissionEpoch(ctx, p.owner.admission.head)
		at := current()
		if err != nil || epoch != req.Epoch || at.Before(last) || at.UnixMilli() >= req.UntilMs || ctx.Err() != nil {
			return false
		}
		last = at
		return true
	}

	refresh := func() bool {
		if !live() {
			return false
		}
		next, err := p.fence(ctx, req, f, current)
		if err != nil {
			return false
		}
		req = next
		return live()
	}
	// Never replay CONFIG over an existing projection. In particular a lost
	// clock must not be re-created by an approval retry. POLICY rechecks custody
	// even on an already issued request, without invoking Issue in that case.
	if req.ApprovalHash != "" || req.PermitHash != "" || !refresh() {
		return 0, enrollment.ErrUnavailable
	}
	if req.ApprovalHash == "" {
		if runLocalTrialStage(ctx, p.config, req, last) != nil || !refresh() || req.ApprovalHash == "" {
			return 0, enrollment.ErrUnavailable
		}
	}
	if runLocalTrialStage(ctx, p.policy, req, last) != nil || !refresh() || req.PermitHash == "" {
		return 0, enrollment.ErrUnavailable
	}
	return req.UntilMs, nil
}
