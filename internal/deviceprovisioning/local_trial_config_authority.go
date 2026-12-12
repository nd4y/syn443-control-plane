package deviceprovisioning

import (
	"context"
	"crypto/ecdsa"
	"database/sql"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/configuration"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
	"github.com/nd4y/syn443-control-plane/internal/localtrial"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusauthority"
)

// LocalTrialConfigScope is supplied by the CONFIG owner for one admission.
// No field is a capability. The installed bootstrap, original request and
// first clock policy are all independently checked.
type LocalTrialConfigScope struct {
	AdmissionID, ServiceAuthority, ClockPolicyHash string `json:"-"`
	ClockVersion, TrialMs, ReserveMs               int64  `json:"-"`
}

func (LocalTrialConfigScope) String() string     { return "LocalTrialConfigScope([redacted])" }
func (s LocalTrialConfigScope) GoString() string { return s.String() }

type authenticatedTrialSnapshot struct {
	metadata  localTrialAdmissionMetadata
	plan      localTrialClockPlan
	verified  enrollment.LocalTrialBaselineResult
	admission LocalTrialConfigAdmission
}

type authenticatedTrialAuthority struct {
	store       *enrollment.Store
	verifier    invitation.Verifier
	head        supportstatusauthority.EpochHead
	origin, acr string
	roots       map[string]*ecdsa.PublicKey
	baseline    *LocalTrialBaselineClient
	scope       LocalTrialConfigScope
	clock       localTrialClockPolicy
	first       atomic.Pointer[authenticatedTrialSnapshot]
}

func (*authenticatedTrialAuthority) String() string     { return "LocalTrialConfigAuthority([redacted])" }
func (s *authenticatedTrialAuthority) GoString() string { return s.String() }

// NewAuthenticatedLocalTrialConfigAuthority binds an explicit CONFIG owner to
// one admission and a pinned Enrollment client. Approval and the post-commit
// readback must independently reopen the original proof and see the same state.
// No authority, signer, worker or database role is enabled at startup.
func NewAuthenticatedLocalTrialConfigAuthority(ctx context.Context, store *enrollment.Store, verifier invitation.Verifier,
	head supportstatusauthority.EpochHead, origin, acr string, roots map[string]*ecdsa.PublicKey,
	baseline *LocalTrialBaselineClient, scope LocalTrialConfigScope) (LocalTrialConfigAuthority, error) {
	if ctx == nil || ctx.Err() != nil || store == nil || store.DB == nil || verifier == nil || head == nil ||
		baseline == nil || baseline.client == nil || baseline.endpoint == "" ||
		len(scope.AdmissionID) != 43 || len(scope.ServiceAuthority) != 43 || len(scope.ClockPolicyHash) != 43 ||
		!archiveAdmissionDigest(scope.AdmissionID) || !archiveAdmissionDigest(scope.ServiceAuthority) || len(origin) > 2048 || len(acr) > 128 {
		return nil, enrollment.ErrDenied
	}
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Path != "" ||
		u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.String() != origin || strings.ToLower(u.Hostname()) != u.Hostname() {
		return nil, enrollment.ErrDenied
	}
	clock := localTrialClockPolicy{version: scope.ClockVersion, trialMs: scope.TrialMs, reserveMs: scope.ReserveMs, hash: scope.ClockPolicyHash}
	if _, err := clock.bytes(); err != nil {
		return nil, enrollment.ErrDenied
	}
	owned, err := localTrialOwnedRoots(roots)
	if err != nil || checkLocalTrialBootstrapOwner(ctx, store.DB) != nil {
		return nil, enrollment.ErrDenied
	}
	pinned := *baseline
	return &authenticatedTrialAuthority{store: store, verifier: verifier, head: head, origin: origin, acr: acr,
		roots: owned, baseline: &pinned, scope: scope, clock: clock}, nil
}

// The private v2 baseline verifier checks the signed epoch/floor and the
// Enrollment reader's deployment epoch/maximum holder floor against a single
// pair. Reject an unrepresentable combination. Never rewrite either domain.
// The final metadata fence checks both original holder floors individually.
func (s *authenticatedTrialAuthority) prepare(m localTrialAdmissionMetadata, now time.Time) (LocalTrialConfigAdmission, error) {
	if !m.valid(s.scope.AdmissionID, m.epoch, now) || m.policyEpoch != m.epoch || m.policyFloor != max(m.accountFloor, m.deviceFloor) ||
		m.requestedAt > localtrial.MaxInteger-localtrial.MaxTrialMs-localtrial.MaxReserveMs {
		return LocalTrialConfigAdmission{}, enrollment.ErrDenied
	}
	end := m.requestedAt + s.clock.trialMs
	restore := end + s.clock.reserveMs
	if now.UnixMilli() >= end || end >= m.until || restore >= m.baselineOffline {
		return LocalTrialConfigAdmission{}, enrollment.ErrDenied
	}
	return LocalTrialConfigAdmission{
		ID: m.admission, Actor: m.actor, Action: localtrial.Action, PreviewID: m.preview, PreviewHash: m.previewHash,
		Owner: m.owner, GrantHash: m.grant, GrantIncarnation: m.incarnation,
		CreatedAtMs: m.requestedAt, TrialUntilMs: end, RestoreUntilMs: restore,
		Binding: localtrial.CurrentBinding{
			TrialID: m.trial, OwnDevice: m.device, KeyThumbprint: m.key, ServiceAuthority: s.scope.ServiceAuthority,
			AuthorizationBinding: identity.Hash([]byte(m.key + "\x00" + m.grant)),
			SecurityEpoch:        m.epoch, RevocationFloor: m.policyFloor, BaselinePolicyRevision: m.baselineRevision,
			BaselineEnvelopeHash: m.envelopeHash, BaselineContentHash: m.contentHash,
			TrialAuthorityNotBeforeMs: m.requestedAt, TrialAuthorityUntilMs: m.until,
			BaselineNotBeforeMs: m.baselineNotBefore, BaselineOfflineUntilMs: m.baselineOffline,
		},
	}, nil
}

// Hold the existing v2 registry and admission locks for a bounded local read.
// All locks are released before calling the separate Enrollment key owner.
func (s *authenticatedTrialAuthority) readPreview(ctx context.Context, snapshot *authenticatedTrialSnapshot, now func() time.Time) error {
	tx, err := s.store.DB.BeginTx(ctx, nil)
	if err != nil {
		return enrollment.ErrUnavailable
	}
	defer tx.Rollback()
	anchor := now()
	a, m := &snapshot.admission, snapshot.metadata
	if err := lockLocalTrialInstalledBootstrap(ctx, tx, *a, anchor); err != nil {
		return err
	}
	var ticket string
	var cipher []byte
	var accountUntil int64
	err = tx.QueryRowContext(ctx, `SELECT p.ticket,p.body,least(a.valid_until,9007199254740)*1000
 FROM public.managed_configuration_previews p JOIN public.identity_accounts a ON a.owner=$3
 WHERE p.id=$1 AND p.actor=$2 AND octet_length(p.body) BETWEEN 29 AND 524316
 AND octet_length(p.ticket) BETWEEN 1 AND 90000 AND a.enabled AND a.grant_hash=$4`,
		m.preview, m.actor, m.owner, m.grant).Scan(&ticket, &cipher, &accountUntil)
	defer clear(cipher)
	if err != nil || identity.Hash([]byte(ticket)) != m.previewHash || accountUntil <= a.RestoreUntilMs || tx.Commit() != nil {
		return enrollment.ErrDenied
	}
	preview, err := configuration.VerifyPreview(ctx, ticket, s.roots, s.origin, m.actor, now())
	if err != nil || preview.TargetKind != "device" || preview.TargetID != m.device || len(preview.Recipients) != 1 {
		return enrollment.ErrDenied
	}
	r := preview.Recipients[0]
	if r.Device != m.device || r.Owner != m.owner || r.Thumbprint != m.key || r.GrantHash != m.grant {
		return enrollment.ErrDenied
	}
	raw, err := s.store.Open(cipher, layerProposalAAD(m.preview))
	defer clear(raw)
	if err != nil || len(raw) == 0 || len(raw) > 262144 || configurationHash(raw) != preview.DraftHash {
		return enrollment.ErrDenied
	}
	a.CapabilitiesHash, a.Binding.ProposalHash = r.CapabilitiesHash, identity.Hash(raw)
	snapshot.plan = localTrialClockPlan{created: a.CreatedAtMs, trialUntil: a.TrialUntilMs, restoreUntil: a.RestoreUntilMs,
		trialAuthority: m.until, accountUntil: accountUntil, offlineUntil: m.baselineOffline,
		policyHash: s.clock.hash, snapshotHash: identity.Hash(localTrialClockSnapshot(m))}
	return nil
}

func (s *authenticatedTrialAuthority) Capture(ctx context.Context, id string, at time.Time) (LocalTrialConfigAdmission, error) {
	zero := LocalTrialConfigAdmission{}
	if s == nil || ctx == nil || ctx.Err() != nil || id != s.scope.AdmissionID || !archiveAdmissionDigest(id) {
		return zero, enrollment.ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	started := time.Now()
	now := func() time.Time { return at.Add(time.Since(started)) }
	m, err := readAuthenticatedLocalTrialAdmission(ctx, s.store, s.verifier, s.head, s.origin, s.acr, id, now())
	if err != nil {
		return zero, err
	}
	a, err := s.prepare(m, now())
	if err != nil {
		return zero, err
	}
	snapshot := &authenticatedTrialSnapshot{metadata: m, admission: a}
	if err := s.readPreview(ctx, snapshot, now); err != nil {
		return zero, err
	}
	expected := enrollment.LocalTrialBaselineEvidence{
		Device: m.device, KeyThumbprint: m.key, GrantHash: m.grant, AuthorizationBinding: a.Binding.AuthorizationBinding,
		EnvelopeHash: m.envelopeHash, ContentHash: m.contentHash, Revision: m.baselineRevision, Generation: m.activationGeneration,
		SecurityEpoch: m.policyEpoch, RevocationFloor: m.policyFloor, NotBeforeMs: m.baselineNotBefore, OfflineUntilMs: m.baselineOffline,
		AuthorityUntilMs: min(snapshot.plan.accountUntil, m.baselineOffline), RestoreUntilMs: a.RestoreUntilMs,
	}
	verified, err := s.baseline.VerifyLocalTrialBaseline(ctx, expected, now())
	if err != nil || !archiveAdmissionDigest(verified.PublicationCiphertextHash) || !validLocalTrialBaselineReply(expected, verified.UntilMs, now()) {
		return zero, enrollment.ErrDenied
	}
	snapshot.admission.Binding.BaselineAuthorityUntilMs = verified.UntilMs
	snapshot.verified = verified
	epoch, err := localtrial.AdmissionEpoch(ctx, s.head)
	if err != nil || ctx.Err() != nil || epoch != m.epoch || now().UnixMilli() >= a.TrialUntilMs {
		return zero, enrollment.ErrDenied
	}
	// A later capture cannot silently replace the original proof, snapshot or
	// Enrollment ciphertext, even if the publicly visible fields are unchanged.
	if !s.first.CompareAndSwap(nil, snapshot) && *s.first.Load() != *snapshot {
		return zero, enrollment.ErrDenied
	}
	return snapshot.admission, nil
}

func (s *authenticatedTrialAuthority) LockExact(ctx context.Context, tx *sql.Tx, a LocalTrialConfigAdmission, anchor time.Time) error {
	if s == nil || ctx == nil || ctx.Err() != nil || tx == nil {
		return enrollment.ErrDenied
	}
	first := s.first.Load()
	if first == nil || first.admission != a {
		return enrollment.ErrDenied
	}
	// The independent epoch head is local and lock-free. No OIDC or baseline
	// network operation occurs inside this transaction.
	epoch, err := localtrial.AdmissionEpoch(ctx, s.head)
	if err != nil || epoch != first.metadata.epoch {
		return enrollment.ErrDenied
	}
	plan, err := retainLocalTrialClockPlan(ctx, tx, first.metadata, s.clock, anchor)
	if err != nil || plan != first.plan {
		return enrollment.ErrDenied
	}
	if err := lockLocalTrialBaselineSnapshot(ctx, tx, first.metadata, plan, first.verified, anchor); err != nil {
		return err
	}
	if err := lockLocalTrialInstalledBootstrap(ctx, tx, a, anchor); err != nil {
		return err
	}
	// The owner head can advance independently while the SQL locks are pending.
	after, err := localtrial.AdmissionEpoch(ctx, s.head)
	if err != nil || after != epoch || ctx.Err() != nil {
		return enrollment.ErrDenied
	}
	return nil
}
