package deviceprovisioning

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"database/sql"
	"encoding/json"
	"math/big"
	"slices"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/catalog"
	"github.com/nd4y/syn443-control-plane/internal/configuration"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/localtrial"
)

const localTrialConfigArtifactLimit = 360448

// LocalTrialConfigAdmission is non-wire trusted owner evidence. Capture must
// independently authenticate the original exact trial-action receipt, fresh
// admin MFA/DPoP, exact trial grant/incarnation and current enrolled own device.
// Browser principal equality and wildcard preview grants are not that proof.
// Binding identifies the independently verified current/acknowledged baseline;
// it must not be reconstructed from preview recipients or ordinary head hashes.
// CandidateContentHash must be empty: only this component's compiler supplies it.
// ProposalHash binds the exact immutable retained proposal bytes. All cutoffs,
// trial identity, service authority and original grant identity are immutable.
type LocalTrialConfigAdmission struct {
	ID, Actor, Action, PreviewID, PreviewHash string                    `json:"-"`
	Owner, GrantHash, CapabilitiesHash        string                    `json:"-"`
	GrantIncarnation                          int64                     `json:"-"`
	CreatedAtMs, TrialUntilMs, RestoreUntilMs int64                     `json:"-"`
	Binding                                   localtrial.CurrentBinding `json:"-"`
}

func (LocalTrialConfigAdmission) String() string     { return "LocalTrialConfigAdmission([redacted])" }
func (v LocalTrialConfigAdmission) GoString() string { return v.String() }

// Capture may do authentication I/O, outside SQL locks. LockExact must perform
// only bounded current authority/baseline checks in the supplied transaction,
// including original grant incarnation, epoch/floor and exact signed baseline.
// anchor is sampled after BEGIN and reused for every fence in that transaction.
// SQL adds the transaction elapsed time once, including time spent on locks.
// It must acquire no incompatible lock through another connection. A provider
// for a cross-process baseline must supply a compatible owned fence, not trust
// a stale lookup. NewAuthenticatedLocalTrialConfigAuthority supplies these
// checks for one explicitly configured admission. There is no fallback.
type LocalTrialConfigAuthority interface {
	Capture(context.Context, string, time.Time) (LocalTrialConfigAdmission, error)
	LockExact(ctx context.Context, tx *sql.Tx, admission LocalTrialConfigAdmission, anchor time.Time) error
}

// RetainFirst atomically inserts or reads exactly the first ciphertext for this
// admission in the supplied transaction. It must not commit independently and
// must reject foreign admission/owner/incarnation collisions. Returned bytes
// are owned, bounded to localTrialConfigArtifactLimit+28 and cleared by caller.
// Only sealed CONFIG-owned bytes cross this seam. It confers no SQL privileges.
// anchor comes from the trusted monotonic owner clock immediately after BEGIN,
// once per transaction. SQL includes elapsed transaction time, including waits.
type LocalTrialConfigRetention interface {
	RetainFirst(context.Context, *sql.Tx, LocalTrialConfigAdmission, []byte, time.Time) ([]byte, error)
}

// This unsigned private metadata is not a POLICY permit or an execution grant.
type LocalTrialConfigApproval struct {
	Trial        localtrial.Trial `json:"-"`
	ApprovalHash string           `json:"-"`
}

func (LocalTrialConfigApproval) String() string {
	return "LocalTrialConfigApproval([unsigned,redacted])"
}
func (v LocalTrialConfigApproval) GoString() string { return v.String() }

type localTrialConfigArtifact struct {
	SchemaVersion                              int
	AdmissionID, Actor, PreviewID, PreviewHash string
	Owner, GrantHash, CapabilitiesHash         string
	GrantIncarnation                           int64
	DependencyHash, EffectiveHash              string
	Trial                                      localtrial.Trial
	Candidate                                  []byte
}

type LocalTrialConfigApprover struct {
	compiler  *ConfigurationPublisher
	authority LocalTrialConfigAuthority
	retention LocalTrialConfigRetention
}

func (*LocalTrialConfigApprover) String() string     { return "LocalTrialConfigApprover([redacted])" }
func (v *LocalTrialConfigApprover) GoString() string { return v.String() }

// This explicit component has no listener, scheduler, default factory, signer
// or ordinary publication effect. Runtime authority/retention installation is
// deliberately a separate owner responsibility.
func NewLocalTrialConfigApprover(ctx context.Context, store *enrollment.Store, sources *catalog.Store, origin string,
	roots map[string]*ecdsa.PublicKey, authority LocalTrialConfigAuthority, retention LocalTrialConfigRetention) (*LocalTrialConfigApprover, error) {
	if ctx == nil || ctx.Err() != nil || store == nil || store.DB == nil || sources == nil || authority == nil || retention == nil || len(origin) > 2048 || len(roots) < 1 || len(roots) > 8 {
		return nil, enrollment.ErrDenied
	}
	owned := make(map[string]*ecdsa.PublicKey, len(roots))
	for id, key := range roots {
		if !configurationObjectID.MatchString(id) || key == nil || key.Curve != elliptic.P256() || key.X == nil || key.Y == nil || !elliptic.P256().IsOnCurve(key.X, key.Y) {
			return nil, enrollment.ErrDenied
		}
		owned[id] = &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).Set(key.X), Y: new(big.Int).Set(key.Y)}
	}
	if err := ConfigurationRuntimeRole(ctx, store.DB, true); err != nil {
		return nil, enrollment.ErrDenied
	}
	return &LocalTrialConfigApprover{compiler: &ConfigurationPublisher{Store: store, Sources: sources, Origin: origin, Roots: owned}, authority: authority, retention: retention}, nil
}

func (a LocalTrialConfigAdmission) trial(candidateHash string) localtrial.Trial {
	b := a.Binding
	return localtrial.Trial{SchemaVersion: 1, Action: localtrial.Action, Completion: localtrial.Completion,
		TrialID: b.TrialID, TargetDevice: b.OwnDevice, KeyThumbprint: b.KeyThumbprint, ServiceAuthority: b.ServiceAuthority, AuthorizationBinding: b.AuthorizationBinding,
		SecurityEpoch: b.SecurityEpoch, RevocationFloor: b.RevocationFloor, BaselinePolicyRevision: b.BaselinePolicyRevision, BaselineEnvelopeHash: b.BaselineEnvelopeHash,
		BaselineContentHash: b.BaselineContentHash, CandidateContentHash: candidateHash, ProposalHash: b.ProposalHash,
		CreatedAtMs: a.CreatedAtMs, TrialUntilMs: a.TrialUntilMs, RestoreUntilMs: a.RestoreUntilMs}
}

func (a LocalTrialConfigAdmission) current(trial localtrial.Trial, at time.Time) error {
	if trial != a.trial(trial.CandidateContentHash) {
		return enrollment.ErrDenied
	}
	b := a.Binding
	b.CandidateContentHash = trial.CandidateContentHash
	hash, err := localtrial.TrialHash(trial)
	if err != nil {
		return enrollment.ErrDenied
	}
	// Data validation only: these unsigned claims are never returned or signed.
	claims := localtrial.PermitClaims{SchemaVersion: 1, Audience: localtrial.PermitAudience, Scope: localtrial.Action, TrialHash: hash, IssuedAtMs: a.CreatedAtMs, Trial: trial}
	if localtrial.ValidateForCurrent(claims, trial, b, localtrial.Window{LowerMs: at.UnixMilli(), UpperMs: at.UnixMilli()}) != nil {
		return enrollment.ErrDenied
	}
	return nil
}

func localTrialConfigAAD(id string) string { return "local-trial-config/v1/" + id }

// Approve accepts only an opaque admission selector, never engine bytes or a
// caller's current authority. now is a trusted owner Store.Now clock anchor.
func (s *LocalTrialConfigApprover) Approve(ctx context.Context, id string, now time.Time) (LocalTrialConfigApproval, error) {
	return s.approve(ctx, id, now, nil)
}

// The optional private hook runs only inside the existing exact retained-byte
// and current-source/authority fences. No unsigned public result enters it.
func (s *LocalTrialConfigApprover) approve(ctx context.Context, id string, now time.Time, hook localTrialConfigHook) (LocalTrialConfigApproval, error) {
	zero := LocalTrialConfigApproval{}
	if s == nil || s.compiler == nil || s.authority == nil || s.retention == nil || ctx == nil || ctx.Err() != nil || !configurationRequestID.MatchString(id) || now.UnixMilli() < 1 || now.UnixMilli() > localtrial.MaxInteger {
		return zero, enrollment.ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	started := time.Now()
	current := func() time.Time { return now.Add(time.Since(started)) }
	if ConfigurationRuntimeRole(ctx, s.compiler.Store.DB, true) != nil {
		return zero, enrollment.ErrDenied
	}
	a, err := s.authority.Capture(ctx, id, current())
	if err != nil || ctx.Err() != nil || a.ID != id || a.Action != localtrial.Action || !configurationRequestID.MatchString(a.Actor) || !configurationRequestID.MatchString(a.PreviewID) || a.GrantIncarnation < 1 || a.GrantIncarnation > localtrial.MaxInteger || a.Binding.CandidateContentHash != "" || a.CreatedAtMs > current().UnixMilli() || a.TrialUntilMs <= current().UnixMilli() {
		return zero, enrollment.ErrDenied
	}
	prepared, err := s.compiler.prepareLocalTrial(ctx, a, current)
	if err != nil {
		return zero, err
	}
	plain, compiled, trial, expires := prepared.plain, prepared.compiled, prepared.trial, prepared.expires
	defer clear(plain)
	sealed := s.compiler.Store.Seal(plain, localTrialConfigAAD(id))
	defer clear(sealed)
	fence := func(tx *sql.Tx, anchor time.Time) error {
		if ctx.Err() != nil || current().UnixMilli() >= expires || a.current(trial, current()) != nil {
			return enrollment.ErrDenied
		}
		if err := compiled.lock(ctx, tx, current()); err != nil {
			return err
		}
		if err := s.authority.LockExact(ctx, tx, a, anchor); err != nil {
			return err
		}
		if ctx.Err() != nil || current().UnixMilli() >= expires || a.current(trial, current()) != nil {
			return enrollment.ErrDenied
		}
		return nil
	}
	tx, err := s.compiler.Store.DB.BeginTx(ctx, nil)
	if err != nil {
		return zero, enrollment.ErrUnavailable
	}
	anchor := current()
	defer tx.Rollback()
	if err = fence(tx, anchor); err != nil {
		return zero, enrollment.ErrDenied
	}
	first, err := s.retention.RetainFirst(ctx, tx, a, sealed, anchor)
	defer clear(first)
	if err != nil || len(first) < 29 || len(first) > localTrialConfigArtifactLimit+28 {
		return zero, enrollment.ErrUnavailable
	}
	retained, err := s.compiler.Store.Open(first, localTrialConfigAAD(id))
	defer clear(retained)
	if err != nil || !bytes.Equal(retained, plain) {
		return zero, enrollment.ErrConflict
	}
	if hook != nil {
		if err = hook(tx, a, trial, identity.Hash(plain), min(expires, trial.TrialUntilMs), true, anchor); err != nil {
			return zero, err
		}
	}
	if err = fence(tx, anchor); err != nil {
		return zero, enrollment.ErrDenied
	}
	if tx.Commit() != nil {
		return zero, enrollment.ErrUnavailable
	}
	// A durable record can outlive withdrawn authority. Never project a success
	// from a late commit or treat a new session/grant as the original admission.
	again, err := s.authority.Capture(ctx, id, current())
	if err != nil || again != a || ctx.Err() != nil {
		return zero, enrollment.ErrUnavailable
	}
	readback, err := s.compiler.Store.DB.BeginTx(ctx, nil)
	if err != nil {
		return zero, enrollment.ErrUnavailable
	}
	readAnchor := current()
	defer readback.Rollback()
	if err = fence(readback, readAnchor); err != nil {
		return zero, enrollment.ErrUnavailable
	}
	if hook != nil {
		if err = hook(readback, a, trial, identity.Hash(plain), min(expires, trial.TrialUntilMs), false, readAnchor); err != nil {
			return zero, enrollment.ErrUnavailable
		}
	}
	if readback.Commit() != nil || ctx.Err() != nil || a.current(trial, current()) != nil || current().UnixMilli() >= expires {
		return zero, enrollment.ErrUnavailable
	}
	return LocalTrialConfigApproval{Trial: trial, ApprovalHash: identity.Hash(plain)}, nil
}

// This result stays with CONFIG. The caller owns and clears the serialized
// artifact. No candidate buffer or plaintext crosses the POLICY boundary.
type localTrialCompilation struct {
	compiled *compiledLayerProposal
	trial    localtrial.Trial
	plain    []byte
	expires  int64
}

func (localTrialCompilation) String() string     { return "LocalTrialCompilation([redacted])" }
func (v localTrialCompilation) GoString() string { return v.String() }

// Reuse exactly the same preview, recipient, layer, source, capability and
// candidate checks for first approval and for current-source revalidation.
// This step cannot retain, sign or publish anything.
func (p *ConfigurationPublisher) prepareLocalTrial(ctx context.Context, a LocalTrialConfigAdmission, current func() time.Time) (localTrialCompilation, error) {
	var zero localTrialCompilation
	var encrypted []byte
	var ticket, hash string
	var issued, expires int64
	err := p.Store.DB.QueryRowContext(ctx, `SELECT CASE WHEN octet_length(body) BETWEEN 29 AND 524316 THEN body ELSE NULL END,ticket,body_hash,issued_at_ms,expires_at_ms FROM managed_configuration_previews WHERE id=$1 AND actor=$2`, a.PreviewID, a.Actor).Scan(&encrypted, &ticket, &hash, &issued, &expires)
	defer clear(encrypted)
	if err != nil || len(encrypted) == 0 || len(ticket) > 90000 || identity.Hash([]byte(ticket)) != a.PreviewHash {
		return zero, enrollment.ErrDenied
	}
	preview, err := configuration.VerifyPreview(ctx, ticket, p.Roots, p.Origin, a.Actor, current())
	if err != nil || preview.IssuedAtMs != issued || preview.ExpiresAtMs != expires || preview.DraftHash != hash || preview.TargetKind != "device" || preview.TargetID != a.Binding.OwnDevice || len(preview.Recipients) != 1 {
		return zero, enrollment.ErrDenied
	}
	r := preview.Recipients[0]
	if r.Owner != a.Owner || r.Device != a.Binding.OwnDevice || r.Thumbprint != a.Binding.KeyThumbprint || r.GrantHash != a.GrantHash || r.CapabilitiesHash != a.CapabilitiesHash {
		return zero, enrollment.ErrDenied
	}
	raw, err := p.Store.Open(encrypted, layerProposalAAD(a.PreviewID))
	defer clear(raw)
	var proposal LayerProposal
	if err != nil || len(raw) > 262144 || configurationHash(raw) != hash || identity.Hash(raw) != a.Binding.ProposalHash || identity.DecodeConfiguration(raw, &proposal) != nil || proposal.TargetKind != "device" || proposal.TargetID != a.Binding.OwnDevice || len(proposal.Bundles) != 1 {
		return zero, enrollment.ErrDenied
	}
	var candidate []byte
	defer func() { clear(candidate) }()
	compiled, err := p.compileCaptured(ctx, a.Actor, "configuration.preview", proposal, current(), func(target enrollment.ConfigurationTarget, p *enrollment.PreparedConfiguration) error {
		defer clear(p.EngineConfig)
		caps, e := configuration.PreviewCapabilitiesHash(target.Capabilities)
		if candidate != nil || e != nil || target.Device != a.Binding.OwnDevice || target.Owner != a.Owner || target.Thumbprint != a.Binding.KeyThumbprint || target.GrantHash != a.GrantHash || target.CurrentRevision != a.Binding.BaselinePolicyRevision || caps != a.CapabilitiesHash || len(p.EngineConfig) < 1 || len(p.EngineConfig) > localtrial.MaxCandidateBytes {
			return enrollment.ErrDenied
		}
		candidate = append([]byte(nil), p.EngineConfig...)
		return nil
	})
	if err != nil || compiled == nil || len(candidate) == 0 {
		return zero, enrollment.ErrDenied
	}
	if compiled.draftHash != preview.DraftHash || compiled.dependencyHash != preview.DependencyHash || compiled.effectiveHash != preview.EffectiveHash || proposal.DraftID != preview.DraftID || proposal.DraftRevision != preview.DraftRevision || proposal.Mode != preview.Mode || !slices.Equal(compiled.snapshot.Recipients, preview.Recipients) {
		return zero, enrollment.ErrConflict
	}
	trial := a.trial(configurationHash(candidate))
	if a.current(trial, current()) != nil || localtrial.MatchCompiledCandidate(trial, candidate) != nil {
		return zero, enrollment.ErrDenied
	}
	artifact := localTrialConfigArtifact{SchemaVersion: 1, AdmissionID: a.ID, Actor: a.Actor, PreviewID: a.PreviewID, PreviewHash: a.PreviewHash, Owner: a.Owner, GrantHash: a.GrantHash, CapabilitiesHash: a.CapabilitiesHash, GrantIncarnation: a.GrantIncarnation, DependencyHash: compiled.dependencyHash, EffectiveHash: compiled.effectiveHash, Trial: trial, Candidate: candidate}
	plain, err := json.Marshal(artifact)
	if err != nil || len(plain) > localTrialConfigArtifactLimit {
		clear(plain)
		return zero, enrollment.ErrDenied
	}
	return localTrialCompilation{compiled: compiled, trial: trial, plain: plain, expires: expires}, nil
}
