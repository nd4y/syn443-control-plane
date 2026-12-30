package deviceprovisioning

import (
	"context"
	"crypto/ecdsa"
	"maps"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/localtrial"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusauthority"
)

// Only the committed selector crosses into each owner. The two factories
// independently supply their own authenticated authority and signing role.
type LocalTrialConfigSignerFactory func(context.Context, string) (*LocalTrialConfigSigner, error)
type LocalTrialPolicyIssuerFactory func(context.Context, string) (*LocalTrialPolicyIssuer, error)

type localTrialConfigPreparation struct{ open LocalTrialConfigSignerFactory }
type localTrialPolicyPreparation struct{ open LocalTrialPolicyIssuerFactory }

func NewLocalTrialConfigPreparation(open LocalTrialConfigSignerFactory) (LocalTrialPreparationStage, error) {
	if open == nil {
		return nil, enrollment.ErrDenied
	}
	return &localTrialConfigPreparation{open: open}, nil
}

func NewLocalTrialPolicyPreparation(open LocalTrialPolicyIssuerFactory) (LocalTrialPreparationStage, error) {
	if open == nil {
		return nil, enrollment.ErrDenied
	}
	return &localTrialPolicyPreparation{open: open}, nil
}

type trialOwnerAttempt struct {
	job         LocalTrialPreparation
	at, started time.Time
}

// Include opening the owner in the original monotonic budget. A shorter
// dispatch cutoff never changes the signed trial clock or renews a grant.
func (a trialOwnerAttempt) begin(ctx context.Context, budget time.Duration) (context.Context, context.CancelFunc, error) {
	p := a.job
	if ctx == nil || ctx.Err() != nil || len(p.AdmissionID) != 43 || !archiveAdmissionDigest(p.AdmissionID) ||
		p.Epoch < 1 || p.Epoch > localtrial.MaxInteger || a.at.Before(time.UnixMilli(1)) ||
		!a.at.Before(time.UnixMilli(localtrial.MaxInteger-240000)) ||
		p.UntilMs <= a.at.UnixMilli() || p.UntilMs-a.at.UnixMilli() > 180000 {
		return nil, nil, enrollment.ErrDenied
	}
	step, cancel := context.WithDeadline(ctx, a.started.Add(min(budget, time.UnixMilli(p.UntilMs).Sub(a.at))))
	return step, cancel, nil
}

func (a trialOwnerAttempt) now() time.Time { return a.at.Add(time.Since(a.started)) }

func (a trialOwnerAttempt) live(ctx context.Context, head supportstatusauthority.EpochHead) bool {
	epoch, err := localtrial.AdmissionEpoch(ctx, head)
	return err == nil && epoch == a.job.Epoch && ctx.Err() == nil && a.now().UnixMilli() < a.job.UntilMs
}

func (a trialOwnerAttempt) matches(proof *authenticatedTrialSnapshot, admission LocalTrialConfigAdmission) bool {
	return proof != nil && proof.admission == admission && admission.ID == a.job.AdmissionID &&
		admission.Binding.SecurityEpoch == a.job.Epoch && a.job.UntilMs <= proof.metadata.until &&
		proof.metadata.valid(a.job.AdmissionID, a.job.Epoch, a.now())
}

func trialPreparationRoots(a, b map[string]*ecdsa.PublicKey) bool {
	return len(a) > 0 && len(a) <= 8 && maps.EqualFunc(a, b, func(x, y *ecdsa.PublicKey) bool {
		return validReconnectPolicyPublicKey(x) && validReconnectPolicyPublicKey(y) && x.Equal(y)
	})
}

func (s *localTrialConfigPreparation) PrepareLocalTrial(ctx context.Context, p LocalTrialPreparation, at time.Time) error {
	if s == nil || s.open == nil || p.ApprovalHash != "" || p.PermitHash != "" {
		return enrollment.ErrDenied
	}
	a := trialOwnerAttempt{p, at, time.Now()}
	step, cancel, err := a.begin(ctx, 15*time.Second)
	if err != nil {
		return err
	}
	defer cancel()
	signer, err := s.open(step, p.AdmissionID)
	if err != nil || step.Err() != nil || signer == nil || !signer.project || signer.approver == nil || signer.approver.compiler == nil {
		return enrollment.ErrDenied
	}
	compiler := signer.approver.compiler
	auth, _ := signer.approver.authority.(*authenticatedTrialAuthority)
	if auth == nil || auth.scope.AdmissionID != p.AdmissionID || auth.store == nil || compiler.Store != auth.store ||
		!auth.store.TrialReaderReady(auth.store.DB) || !compiler.Sources.TrialSourceReady(auth.store.DB) ||
		compiler.Origin != auth.origin || !trialPreparationRoots(compiler.Roots, auth.roots) || !a.live(step, auth.head) {
		return enrollment.ErrDenied
	}
	port, err := projectedTrialRetention(step, signer.approver)
	if err != nil || port != signer.retention {
		return enrollment.ErrDenied
	}
	// Pin the exact epoch and receipt before any CONFIG write. Approve
	// independently reacquires this same proof and checks the signed first
	// projection under lock and again in a fresh post-commit transaction.
	admission, err := auth.Capture(step, p.AdmissionID, a.now())
	if err != nil || !a.matches(auth.first.Load(), admission) || !a.live(step, auth.head) {
		return enrollment.ErrDenied
	}
	first, err := signer.Approve(step, p.AdmissionID, a.now())
	if err != nil || len(first.Compact) == 0 || len(first.Compact) > localtrial.MaxSignedBytes ||
		!a.live(step, auth.head) || !a.matches(auth.first.Load(), admission) || admission.current(first.Trial, a.now()) != nil || step.Err() != nil {
		return enrollment.ErrUnavailable
	}
	return nil
}

func (s *localTrialPolicyPreparation) PrepareLocalTrial(ctx context.Context, p LocalTrialPreparation, at time.Time) error {
	if s == nil || s.open == nil || (p.ApprovalHash != "" && !archiveAdmissionDigest(p.ApprovalHash)) || (p.PermitHash != "" && (p.ApprovalHash == "" || !archiveAdmissionDigest(p.PermitHash))) {
		return enrollment.ErrDenied
	}
	a := trialOwnerAttempt{p, at, time.Now()}
	step, cancel, err := a.begin(ctx, 5*time.Second)
	if err != nil {
		return err
	}
	defer cancel()
	issuer, err := s.open(step, p.AdmissionID)
	if err != nil || step.Err() != nil || issuer == nil {
		return enrollment.ErrDenied
	}
	custody, _ := issuer.owner.(*LocalTrialPolicyCustody)
	if custody == nil || custody.reader == nil || custody.reader.id != p.AdmissionID ||
		!trialPreparationRoots(issuer.configRoots, custody.reader.roots) || !trialPreparationRoots(issuer.policyRoots, custody.roots) {
		return enrollment.ErrDenied
	}
	auth, _ := custody.reader.authority.(*authenticatedTrialPolicyAuthority)
	store, _ := custody.store.(*SQLLocalTrialPolicyStore)
	if auth == nil || auth.id != p.AdmissionID || store == nil || store.db == nil || custody.reader.store != store ||
		!a.live(step, auth.head) {
		return enrollment.ErrDenied
	}
	// Reopen CONFIG's authenticated first approval through POLICY's own
	// restricted reader. Neither its receipt nor its compact is a job input.
	before, err := custody.Current(step, p.AdmissionID, a.now())
	if err != nil || !a.matches(auth.first.Load(), before.Admission) || !a.live(step, auth.head) {
		return enrollment.ErrDenied
	}
	if p.ApprovalHash != "" && before.Approval.Hash != p.ApprovalHash {
		return enrollment.ErrDenied
	}
	permit := before.Permit.Compact
	if p.PermitHash != "" {
		// The dispatcher already observed issuance. Never recreate a lost
		// permit, even if both the audit and row disappear before this call.
		if before.Permit.Hash != p.PermitHash || permit == "" {
			return enrollment.ErrDenied
		}
	} else {
		permit, err = issuer.Issue(step, p.AdmissionID, a.now())
	}
	pin, first := custody.reader.first.Load(), custody.first.Load()
	if err != nil || pin == nil || first == nil || pin.admission != before.Admission || first.First.Compact != permit ||
		!a.matches(auth.first.Load(), before.Admission) || custody.verifyPermit(before, pin.projection, *first, a.now()) != nil ||
		!a.live(step, auth.head) || before.Admission.current(before.Trial, a.now()) != nil || step.Err() != nil {
		return enrollment.ErrUnavailable
	}
	return nil
}
