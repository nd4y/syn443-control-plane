package deviceprovisioning

import (
	"context"
	"encoding/json"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/localtrial"
)

// LocalTrialDelivery reads one previously bound admission. Enrollment owns
// the authenticated device session and must fence it again before replying.
// No compiler, signing key or storage mutation capability is exposed here.
type LocalTrialDelivery struct {
	id, service string
	current     func(context.Context, string, time.Time) (LocalTrialPolicySnapshot, error)
	proof       func() *authenticatedTrialSnapshot
	projection  func() *localTrialPolicyReadPin
	prepare     func(context.Context, LocalTrialConfigAdmission, func() time.Time) (localTrialCompilation, error)
}

func (*LocalTrialDelivery) String() string     { return "LocalTrialDelivery([redacted])" }
func (d *LocalTrialDelivery) GoString() string { return d.String() }

// NewLocalTrialDelivery binds the authenticated CONFIG compiler and the
// existing read capability of POLICY to the same restricted database.
func NewLocalTrialDelivery(approver *LocalTrialConfigApprover, custody *LocalTrialPolicyCustody) (*LocalTrialDelivery, error) {
	if approver == nil || approver.compiler == nil || custody == nil || custody.reader == nil {
		return nil, enrollment.ErrDenied
	}
	config, _ := approver.authority.(*authenticatedTrialAuthority)
	auth, _ := custody.reader.authority.(*authenticatedTrialPolicyAuthority)
	store, _ := custody.store.(*SQLLocalTrialPolicyStore)
	p := approver.compiler
	if config == nil || config.store == nil || config.verifier == nil || config.head == nil || config.baseline == nil ||
		auth == nil || auth.head == nil || auth.capture == nil || auth.lockSources == nil || auth.clock != config.clock ||
		!archiveAdmissionDigest(auth.id) || auth.id != config.scope.AdmissionID || auth.id != custody.reader.id ||
		!archiveAdmissionDigest(config.scope.ServiceAuthority) || store == nil || store.db == nil || custody.reader.store != store ||
		p.Store == nil || p.Store.DB != store.db || config.store.DB != store.db || !p.Sources.TrialSourceReady(store.db) ||
		p.Origin != config.origin || p.Origin == "" {
		return nil, enrollment.ErrDenied
	}
	roots, err := localTrialOwnedRoots(p.Roots)
	if err != nil {
		return nil, enrollment.ErrDenied
	}
	db, sources := *p.Store, *p.Sources
	compiler := &ConfigurationPublisher{Store: &db, Sources: &sources, Origin: p.Origin, Roots: roots}
	return &LocalTrialDelivery{
		id: auth.id, service: config.scope.ServiceAuthority,
		current: custody.Current, proof: auth.first.Load, projection: custody.reader.first.Load,
		prepare: compiler.prepareLocalTrial,
	}, nil
}

// These immutable pins constrain a successful fresh read. They cannot
// authorize delivery on their own or select another admission by witness.
func (d *LocalTrialDelivery) cutoff(req enrollment.LocalTrialDeliveryRequest, s LocalTrialPolicySnapshot, now time.Time) int64 {
	proof, pin := d.proof(), d.projection()
	if proof == nil || pin == nil || proof.admission != s.Admission || pin.admission != s.Admission ||
		s.Admission.ID != d.id || s.Admission.current(s.Trial, now) != nil || !s.Permit.valid(s.Approval.Hash) {
		return 0
	}
	m, p := proof.metadata, pin.projection
	if !m.valid(d.id, req.SecurityEpoch, now) || m.witness != req.WitnessID || m.trial != req.TrialID ||
		m.device != req.TargetDevice || m.owner != req.Owner || m.key != req.KeyThumbprint || m.grant != req.GrantHash ||
		m.intentHash != req.AdminIntentHash || m.sessionGeneration != req.SessionGeneration ||
		m.baselineRevision != req.BaselinePolicyRevision || m.activationGeneration != req.BaselineActivationGeneration ||
		m.envelopeHash != req.BaselineEnvelopeHash || m.contentHash != req.BaselineContentHash ||
		s.Trial.ServiceAuthority != req.ServiceAuthority || p.AdmissionID != d.id || p.ArtifactHash != s.ArtifactHash ||
		p.CompactHash != s.Approval.Hash || p.CandidateContentHash != s.Trial.CandidateContentHash {
		return 0
	}
	return min(req.UntilMs, m.until, p.AuthorityUntilMs, s.ApprovalUntilMs, s.Trial.TrialUntilMs)
}

// Extract only the engine bytes from CONFIG's own freshly serialized artifact.
// Match its complete approval commitment before decoding the candidate.
func (d *LocalTrialDelivery) candidate(ctx context.Context, s LocalTrialPolicySnapshot, current func() time.Time) ([]byte, int64, error) {
	prepared, err := d.prepare(ctx, s.Admission, current)
	defer clear(prepared.plain)
	if err != nil || ctx.Err() != nil || prepared.compiled == nil || prepared.trial != s.Trial ||
		len(prepared.plain) == 0 || len(prepared.plain) > localTrialConfigArtifactLimit || identity.Hash(prepared.plain) != s.ArtifactHash {
		return nil, 0, enrollment.ErrDenied
	}
	until := min(prepared.compiled.until, prepared.expires, s.Trial.TrialUntilMs)
	var artifact struct{ Candidate []byte }
	if current().UnixMilli() >= until || json.Unmarshal(prepared.plain, &artifact) != nil ||
		localtrial.MatchCompiledCandidate(s.Trial, artifact.Candidate) != nil {
		clear(artifact.Candidate)
		return nil, 0, enrollment.ErrDenied
	}
	return artifact.Candidate, until, nil
}

// DeliverLocalTrial revalidates the original admission, sources and four
// audited records on both sides of compilation. The recipient owns returned
// candidate bytes and must clear them after the final session check and send.
func (d *LocalTrialDelivery) DeliverLocalTrial(ctx context.Context, req enrollment.LocalTrialDeliveryRequest, now time.Time) (enrollment.LocalTrialDeliveryResult, error) {
	var zero enrollment.LocalTrialDeliveryResult
	if d == nil || d.current == nil || d.proof == nil || d.projection == nil || d.prepare == nil || ctx == nil || ctx.Err() != nil ||
		now.Before(time.UnixMilli(1)) || !now.Before(time.UnixMilli(localtrial.MaxInteger-240000)) ||
		req.UntilMs <= now.UnixMilli() || req.UntilMs > localtrial.MaxInteger || req.ServiceAuthority != d.service ||
		len(req.WitnessID) != 43 || !archiveAdmissionDigest(req.WitnessID) {
		return zero, enrollment.ErrDenied
	}
	started := time.Now()
	current := func() time.Time { return now.Add(time.Since(started)) }
	step, cancel := context.WithTimeout(ctx, min(10*time.Second, time.UnixMilli(req.UntilMs).Sub(now)))
	defer cancel()
	first, err := d.current(step, d.id, current())
	if err != nil || step.Err() != nil {
		return zero, enrollment.ErrDenied
	}
	until := d.cutoff(req, first, current())
	if until <= current().UnixMilli() {
		return zero, enrollment.ErrDenied
	}
	candidate, expires, err := d.candidate(step, first, current)
	until = min(until, expires)
	if err != nil || step.Err() != nil || current().UnixMilli() >= until {
		clear(candidate)
		return zero, enrollment.ErrDenied
	}
	// Include the original permit itself in equality, even on a retry.
	last, err := d.current(step, d.id, current())
	if err != nil || last != first || d.cutoff(req, last, current()) < until || step.Err() != nil || current().UnixMilli() >= until {
		clear(candidate)
		return zero, enrollment.ErrDenied
	}
	return enrollment.LocalTrialDeliveryResult{
		Review: enrollment.LocalTrialDeliveryReview{
			AdmissionID: first.Admission.ID, AdminIntentHash: req.AdminIntentHash, PreviewHash: first.Admission.PreviewHash,
			TrialAuthorityUntilMs:    first.Admission.Binding.TrialAuthorityUntilMs,
			BaselineAuthorityUntilMs: first.Admission.Binding.BaselineAuthorityUntilMs,
		},
		Candidate: candidate, Permit: first.Permit.Compact, Trial: first.Trial, UntilMs: until,
	}, nil
}
