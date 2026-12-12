//go:build postgres

package deviceprovisioning

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/configuration"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/localtrial"
	"github.com/nd4y/syn443-control-plane/internal/policy"
)

// Compare the production authority with independently assembled fixture
// evidence. Only call counting and fault injection belong to the test.
type joinedTrialAuthority struct {
	authority    LocalTrialConfigAuthority
	baseline     *LocalTrialBaselineClient
	metadata     localTrialAdmissionMetadata
	plan         localTrialClockPlan
	expect       enrollment.LocalTrialBaselineEvidence
	verified     enrollment.LocalTrialBaselineResult
	admission    LocalTrialConfigAdmission
	afterCapture func()
	locked       int
}

func (a *joinedTrialAuthority) Capture(ctx context.Context, id string, at time.Time) (LocalTrialConfigAdmission, error) {
	if id != a.admission.ID {
		return LocalTrialConfigAdmission{}, enrollment.ErrDenied
	}
	got, err := a.authority.Capture(ctx, id, at)
	if err != nil || got != a.admission {
		return LocalTrialConfigAdmission{}, enrollment.ErrDenied
	}
	if change := a.afterCapture; change != nil {
		a.afterCapture = nil
		change()
	}
	return got, nil
}

func (a *joinedTrialAuthority) LockExact(ctx context.Context, tx *sql.Tx, admission LocalTrialConfigAdmission, anchor time.Time) error {
	if admission != a.admission {
		return enrollment.ErrDenied
	}
	a.locked++
	return a.authority.LockExact(ctx, tx, admission, anchor)
}

// Use a genuinely signed ordinary fixture policy with the private Enrollment
// reader's exact epoch and effective floor. The ordinary fixture starts at a
// different epoch/floor, and support floors can exceed its policy revision.
// Install this baseline before the device API reads and acknowledges it.
func seedJoinedTrialBaseline(t *testing.T, n networkFixture) {
	t.Helper()
	var previous []byte
	var revision, floor int64
	device := n.target.Device
	err := fixtureOwner.QueryRowContext(t.Context(), `SELECT d.publication,d.revision,greatest(a.floor,f.floor)
 FROM identity_devices d JOIN managed_support_status_account_floors a ON a.owner=d.owner
 JOIN managed_support_status_device_floors f ON f.device=d.id WHERE d.id=$1`, device).Scan(&previous, &revision, &floor)
	if err != nil || floor < 1 {
		t.Fatal("seed current disposable baseline holder", err)
	}
	defer clear(previous)
	compact, err := n.deviceStore.Open(previous, fmt.Sprintf("publication/v1/%s/%d", device, revision))
	if err != nil {
		t.Fatal("open the fixture's original ordinary policy", err)
	}
	defer clear(compact)
	roots := n.f.invitationAPI(t, n.deviceStore).Roots
	baseline, err := policy.VerifyBound(string(compact), roots, device, n.target.Thumbprint, n.f.now)
	if err != nil {
		t.Fatal("verify original ordinary policy before seeding", err)
	}
	baseline.Revision, baseline.SecurityEpoch, baseline.RevocationFloor = max(revision, floor), 7, floor
	raw, err := json.Marshal(baseline)
	if err != nil {
		t.Fatal("encode synthetic ordinary baseline", err)
	}
	defer clear(raw)
	signed, err := policy.Sign(raw, n.publisher.KeyID, n.publisher.Key, device, baseline.Revision, n.f.now)
	if err != nil {
		t.Fatal("sign synthetic ordinary baseline", err)
	}
	sealed := n.deviceStore.Seal([]byte(signed), fmt.Sprintf("publication/v1/%s/%d", device, baseline.Revision))
	defer clear(sealed)
	if _, err = fixtureOwner.ExecContext(t.Context(), `UPDATE identity_devices SET publication=$2,revision=$3 WHERE id=$1`, device, sealed, baseline.Revision); err != nil {
		t.Fatal("seed signed ordinary baseline in the disposable database", err)
	}
}

func joinedTrialOrdinarySnapshot(t *testing.T, device string) string {
	t.Helper()
	var digest string
	err := fixtureOwner.QueryRowContext(t.Context(), `SELECT encode(sha256(convert_to(jsonb_build_array(
 (SELECT jsonb_build_array(d.revision,encode(sha256(d.publication),'hex'),d.publication_grant_hash,d.offline_until)
  FROM identity_devices d WHERE d.id=$1),
 (SELECT to_jsonb(h) FROM managed_configuration_heads h WHERE h.device=$1),
 (SELECT jsonb_agg(to_jsonb(v) ORDER BY v.revision) FROM managed_configuration_versions v WHERE v.device=$1),
 (SELECT jsonb_agg(to_jsonb(a) ORDER BY a.position) FROM managed_configuration_assignments a WHERE a.device=$1),
 (SELECT to_jsonb(a) FROM identity_policy_activation a WHERE a.device=$1)
 )::text,'UTF8')),'hex')`, device).Scan(&digest)
	if err != nil || digest == "" {
		t.Fatal("snapshot ordinary publication, configuration and activation effects", err)
	}
	return digest
}

func replaceJoinedTrialRegistry(t *testing.T, device string) {
	t.Helper()
	if _, err := fixtureOwner.ExecContext(t.Context(), `UPDATE managed_local_trial_expected_bootstraps SET registry_revision=registry_revision+1 WHERE device=$1`, device); err != nil {
		t.Fatal("replace the disposable owner registry after capture", err)
	}
}

func checkJoinedTrialBaselineDomains(t *testing.T, base *joinedTrialAuthority, now func() time.Time) {
	t.Helper()
	ctx := t.Context()
	m := base.metadata
	if got, err := base.authority.Capture(ctx, m.admission, now()); err != nil || got != base.admission {
		t.Fatal("capture independent signed and support bounds", err)
	}
	lockCaptured := func(a LocalTrialConfigAdmission) error {
		tx, err := fixtureSigner.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		return base.authority.LockExact(ctx, tx, a, now())
	}
	if err := lockCaptured(base.admission); err != nil {
		t.Fatal("current capture did not pass transaction checks", err)
	}
	changed := base.admission
	changed.Binding.ProposalHash = identity.Hash([]byte("a different reviewed proposal"))
	if err := lockCaptured(changed); !errors.Is(err, enrollment.ErrDenied) {
		t.Fatal("authority accepted a different proposal after capture", err)
	}
	lock := func(expected localTrialAdmissionMetadata, plan localTrialClockPlan) error {
		t.Helper()
		tx, err := fixtureSigner.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal("begin restricted CONFIG baseline transaction", err)
		}
		defer tx.Rollback()
		return lockLocalTrialBaselineSnapshot(ctx, tx, expected, plan, base.verified, now())
	}
	if err := lock(m, base.plan); err != nil {
		t.Fatal("authentic signed and support bounds did not pass the caller transaction fence", err)
	}

	for _, change := range []struct {
		name   string
		change func(*localTrialAdmissionMetadata)
	}{
		{"signed revision", func(x *localTrialAdmissionMetadata) { x.baselineRevision++ }},
		{"signed epoch", func(x *localTrialAdmissionMetadata) { x.policyEpoch++ }},
		{"signed policy floor", func(x *localTrialAdmissionMetadata) { x.policyFloor-- }},
	} {
		substitute := m
		change.change(&substitute)
		if !substitute.valid(m.admission, m.epoch, now()) {
			t.Fatal("signed substitution must meet the independent private snapshot shape", change.name)
		}
		// Keep the caller's clock digest internally consistent, so rejection
		// requires comparing its expected tuple with the locked original.
		plan := base.plan
		raw := localTrialClockSnapshot(substitute)
		plan.snapshotHash = identity.Hash(raw)
		clear(raw)
		if err := lock(substitute, plan); !errors.Is(err, enrollment.ErrDenied) {
			t.Fatal("substituted signed policy value passed the original holder fence", change.name, err)
		}
	}

	account, device := m.accountFloor, m.deviceFloor
	if account == device {
		t.Fatal("the disposable holder must have separately allocated live floors")
	}
	advance := `UPDATE managed_support_status_account_floors SET floor=$2 WHERE owner=$1`
	holder, floor := m.owner, account+1
	wantAccount, wantDevice := floor, device
	if device < account {
		advance = `UPDATE managed_support_status_device_floors SET floor=$2 WHERE device=$1`
		holder, floor = m.device, device+1
		wantAccount, wantDevice = account, floor
	}
	if _, err := fixtureOwner.ExecContext(ctx, advance, holder, floor); err != nil {
		t.Fatal("advance only the smaller support floor in the disposable database", err)
	}
	var newAccount, newDevice int64
	err := fixtureOwner.QueryRowContext(ctx, `SELECT a.floor,d.floor FROM managed_support_status_account_floors a,
 managed_support_status_device_floors d WHERE a.owner=$1 AND d.device=$2`, m.owner, m.device).Scan(&newAccount, &newDevice)
	if err != nil || newAccount != wantAccount || newDevice != wantDevice || max(newAccount, newDevice) != max(account, device) {
		t.Fatal("the individual support floor must advance without changing the effective maximum", err)
	}
	if stillVerified, err := base.baseline.VerifyLocalTrialBaseline(ctx, base.expect, now()); err != nil || stillVerified != base.verified {
		t.Fatal("unchanged effective floor must preserve the legacy verified baseline", err)
	}
	if err := lock(m, base.plan); !errors.Is(err, enrollment.ErrDenied) {
		t.Fatal("stale independent support floor passed the original holder fence", err)
	}
	if err := lockCaptured(base.admission); !errors.Is(err, enrollment.ErrDenied) {
		t.Fatal("authority accepted a changed holder floor with the same maximum", err)
	}
	if got, err := base.authority.Capture(ctx, m.admission, now()); err == nil || got != (LocalTrialConfigAdmission{}) {
		t.Fatal("capture revived a stale holder after a floor change")
	}
}

func checkJoinedTrialConfigSigning(t *testing.T, approver *LocalTrialConfigApprover,
	base *joinedTrialAuthority, now func() time.Time) {
	t.Helper()
	ctx := t.Context()
	a := base.admission
	key := trialOwnerKey(t)
	roots := map[string]*ecdsa.PublicKey{"joined-trial-config": &key.PublicKey}
	if _, err := fixtureOwner.ExecContext(ctx, localTrialProjectionSchema); err != nil {
		t.Fatal("install the optional projection after CONFIG custody", err)
	}
	signer, err := NewProjectedLocalTrialConfigSigner(ctx, approver, "joined-trial-config", key, roots)
	if err != nil {
		t.Fatal("open the existing distinct CONFIG signer", err)
	}
	first, err := signer.Approve(ctx, a.ID, now())
	if err != nil || first.Compact == "" || first.Trial.TrialID != a.Binding.TrialID || base.locked < 3 {
		t.Fatal("authenticated v2 admission did not reach first signed CONFIG custody", err)
	}

	type receipt struct {
		compact, compactHash, artifactHash, ciphertextHash string
		previewExpires                                     int64
		audits                                             int
	}
	read := func() receipt {
		t.Helper()
		var row receipt
		var ciphertext []byte
		err := fixtureOwner.QueryRowContext(ctx, `SELECT s.compact,s.compact_hash,s.artifact_hash,r.ciphertext_hash,p.expires_at_ms,r.ciphertext,
 (SELECT count(*) FROM catalog_audit q WHERE q.request_id=s.id AND q.action='configuration.local-trial.approve')
 FROM managed_local_trial_config_approvals s JOIN managed_local_trial_config_retentions r ON r.id=s.id
 JOIN managed_configuration_previews p ON p.id=$2 AND p.actor=r.actor
 JOIN catalog_audit q ON q.id=s.audit_id AND q.request_id=s.id AND q.actor=r.actor AND q.target=r.device
  AND q.action='configuration.local-trial.approve' AND q.outcome='approved' AND q.before_hash=s.artifact_hash AND q.after_hash=s.compact_hash
 WHERE s.id=$1`, a.ID, a.PreviewID).Scan(&row.compact, &row.compactHash, &row.artifactHash, &row.ciphertextHash,
			&row.previewExpires, &ciphertext, &row.audits)
		defer clear(ciphertext)
		if err != nil || row.audits != 1 || row.compact != first.Compact || row.compactHash != identity.Hash([]byte(first.Compact)) ||
			row.ciphertextHash != identity.Hash(ciphertext) {
			t.Fatal("verify first compact, ciphertext and exact audit links", err)
		}
		raw, err := approver.compiler.Store.Open(ciphertext, localTrialConfigAAD(a.ID))
		defer clear(raw)
		var artifact localTrialConfigArtifact
		defer func() { clear(artifact.Candidate) }()
		if err != nil || identity.Hash(raw) != row.artifactHash || identity.DecodeConfiguration(raw, &artifact) != nil ||
			artifact.AdmissionID != a.ID || artifact.Trial != first.Trial || localtrial.MatchCompiledCandidate(first.Trial, artifact.Candidate) != nil {
			t.Fatal("bind the compact to the exact retained CONFIG artifact and compiled candidate", err)
		}
		return row
	}
	retained := read()
	snapshot := readProjectedTrial(t, a, roots, now())
	if snapshot.Trial != first.Trial || snapshot.Approval.Compact != first.Compact {
		t.Fatal("the independent projection did not reproduce signed CONFIG")
	}
	binding, err := localTrialApprovalBinding(a, first.Trial, retained.artifactHash, min(retained.previewExpires, first.Trial.TrialUntilMs))
	if err != nil {
		t.Fatal("reconstruct the signed approval's exact binding", err)
	}
	at := now().UnixMilli()
	window := localtrial.Window{LowerMs: at, UpperMs: at}
	claims, err := policy.VerifyLocalTrialApproval(first.Compact, first.Trial, binding, window, roots)
	if err != nil || claims.ArtifactHash != retained.artifactHash {
		t.Fatal("verify the first signature with its distinct CONFIG root", err)
	}
	if _, err := policy.VerifyLocalTrialApproval(first.Compact, first.Trial, binding, window, approver.compiler.Roots); err == nil {
		t.Fatal("ordinary policy and preview roots verified a CONFIG approval")
	}
	// The original compact must be read from custody even without a usable key.
	signer.key.D.SetInt64(0)
	if again, err := signer.Approve(ctx, a.ID, now()); err != nil || again != first || read() != retained {
		t.Fatal("signed retry changed the first compact, ciphertext or audit", err)
	}
	locked := base.locked
	base.afterCapture = func() { replaceJoinedTrialRegistry(t, a.Binding.OwnDevice) }
	if got, err := signer.Approve(ctx, a.ID, now()); !errors.Is(err, enrollment.ErrUnavailable) || got != (LocalTrialSignedApproval{}) || base.locked != locked+1 {
		t.Fatal("withdrawn bootstrap authority still released a retained signature", err)
	}
	if read() != retained || readProjectedTrial(t, a, roots, now()) != snapshot {
		t.Fatal("the denied re-read changed first-record CONFIG custody")
	}
}

func checkRetainedTrialAuthority(t *testing.T, f *trialAdmissionFixture, authority LocalTrialConfigAuthority, a LocalTrialConfigAdmission) {
	t.Helper()
	ctx := t.Context()
	denied := func() {
		t.Helper()
		if got, err := authority.Capture(ctx, a.ID, f.now()); err == nil || got != (LocalTrialConfigAdmission{}) {
			t.Fatal("retained admission bypassed fresh authorization")
		}
		tx, err := fixtureSigner.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		if err := authority.LockExact(ctx, tx, a, f.now()); !errors.Is(err, enrollment.ErrDenied) {
			t.Fatal("stale capture still authorized an in-transaction read", err)
		}
	}
	f.head.Store(a.Binding.SecurityEpoch + 1)
	denied()
	f.head.Store(a.Binding.SecurityEpoch)
	// Advance only the independent external head after all SQL checks. The
	// database is unchanged, so an entry-time check alone would still pass.
	owner := authority.(*authenticatedTrialAuthority)
	original := owner.head
	reads := 0
	owner.head = func(context.Context) (int64, error) {
		reads++
		if reads == 1 {
			return a.Binding.SecurityEpoch, nil
		}
		return a.Binding.SecurityEpoch + 1, nil
	}
	check, err := fixtureSigner.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	late := authority.LockExact(ctx, check, a, f.now())
	owner.head = original
	if check.Rollback() != nil || reads != 2 || !errors.Is(late, enrollment.ErrDenied) {
		t.Fatal("epoch changed while checking the retained admission", late)
	}
	// Recreate the same text grant with a new incarnation. The original
	// receipt must cease to authorize both capture and retained readback.
	tx, err := fixtureOwner.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	var expiration int64
	if err := tx.QueryRowContext(ctx, `DELETE FROM catalog_acl WHERE actor=$1 AND action=$2 AND target_kind='device'
 AND target_id=$3 RETURNING expires`, a.Actor, a.Action, a.Binding.OwnDevice).Scan(&expiration); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO catalog_acl(actor,action,target_kind,target_id,expires)
 VALUES($1,$2,'device',$3,$4)`, a.Actor, a.Action, a.Binding.OwnDevice, expiration); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	denied()
}

func TestLocalTrialConfigJoinsAdmittedV2WitnessAndSignedEnrollmentBaseline(t *testing.T) {
	for _, name := range []string{"exact", "registry-replaced-after-capture", "signed-first-retry-and-registry-withdrawal", "independent-policy-and-support-bounds"} {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			f := newTrialAdmissionFixtureWithBaseline(t, func(n networkFixture) { seedJoinedTrialBaseline(t, n) })
			for _, definition := range append(LocalTrialConfigBootstrapFenceOwnerDefinitions(), enrollment.RouteDiagnosticActivationReadSchema) {
				if _, err := fixtureOwner.ExecContext(ctx, definition); err != nil {
					t.Fatal("install existing optional disposable owner definitions", err)
				}
			}
			profile, _ := seedTrialBootstrapWitnessProfile(t, f, f.now())
			if err := f.device.InstallLocalTrialBootstrapWitness(ctx, f.epoch); err != nil {
				t.Fatal("install v2 witness on the disposable device API", err)
			}
			body := trialBootstrapWitnessBody(t, f, profile)
			f.request.WitnessID = readTrialBootstrapWitnessReply(t, f.deviceCall(t, http.MethodPost, trialWitnessPath, body, f.n.f.phone, true), 2).WitnessID
			first := trialAdmissionView(t, f.call(t))
			store, err := enrollment.NewStore(fixtureSigner, bytes.Repeat([]byte{91}, 32))
			if err != nil {
				t.Fatal("open restricted CONFIG role", err)
			}
			read := func(ctx context.Context, at time.Time) (localTrialAdmissionMetadata, error) {
				return readAuthenticatedLocalTrialAdmission(ctx, store, f.control.Verifier, f.epoch,
					f.control.Origin, f.control.AssuranceACR, first.AdmissionID, at)
			}
			m, err := read(ctx, f.now())
			if err != nil || m.policyEpoch != m.epoch || m.policyFloor != max(m.accountFloor, m.deviceFloor) {
				t.Fatal("authenticate the exact v2 admission and current ordinary security bounds", err)
			}
			clockPolicy := trialClockPolicyForTest(1, 30000, 10000)
			// Project the expected plan independently, then discard it. Only
			// the real CONFIG transaction can create a durable first clock.
			projection, err := fixtureSigner.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			plan, err := retainLocalTrialClockPlan(ctx, projection, m, clockPolicy, f.now())
			if projection.Rollback() != nil || err != nil {
				t.Fatal("project original clock independently", err)
			}
			clockCount := func(want int) {
				t.Helper()
				var n int
				if err := fixtureOwner.QueryRowContext(ctx, `SELECT count(*) FROM managed_local_trial_clocks WHERE admission_id=$1`, m.admission).Scan(&n); err != nil || n != want {
					t.Fatal("unexpected durable CONFIG clock count", n, err)
				}
			}
			clockCount(0)
			baselineOwner, err := enrollment.NewStoredLocalTrialBaselineVerifier(ctx, f.n.deviceStore, f.epoch,
				func(context.Context) (time.Time, error) { return f.now(), nil }, f.device.Roots)
			if err != nil {
				t.Fatal("open the actual restricted Enrollment baseline verifier", err)
			}
			pki := newRouteActivationPKI(t)
			endpoint := serveLocalTrialBaseline(t, pki, f.now(), baselineOwner)
			client, err := NewLocalTrialBaselineClient(endpoint, pki.roots, pki.client, pki.serverPin)
			if err != nil {
				t.Fatal("set up the isolated pinned Enrollment mTLS consumer", err)
			}
			binding := identity.Hash([]byte(m.key + "\x00" + m.grant))
			expect := enrollment.LocalTrialBaselineEvidence{
				Device: m.device, KeyThumbprint: m.key, GrantHash: m.grant, AuthorizationBinding: binding,
				EnvelopeHash: m.envelopeHash, ContentHash: m.contentHash, Revision: m.baselineRevision, Generation: m.activationGeneration,
				SecurityEpoch: m.policyEpoch, RevocationFloor: m.policyFloor, NotBeforeMs: m.baselineNotBefore,
				OfflineUntilMs: m.baselineOffline, AuthorityUntilMs: min(plan.accountUntil, plan.offlineUntil), RestoreUntilMs: plan.restoreUntil,
			}
			verified, err := client.VerifyLocalTrialBaseline(ctx, expect, f.now())
			if err != nil {
				t.Fatal("verify the real signed and acknowledged baseline through mTLS", err)
			}
			var ticket string
			var encrypted []byte
			if err := store.DB.QueryRowContext(ctx, `SELECT ticket,body FROM managed_configuration_previews WHERE id=$1 AND actor=$2`, m.preview, m.actor).Scan(&ticket, &encrypted); err != nil {
				t.Fatal("read exact retained CONFIG preview", err)
			}
			defer clear(encrypted)
			preview, err := configuration.VerifyPreview(ctx, ticket, f.configRoots, f.control.Origin, m.actor, f.now())
			if err != nil || identity.Hash([]byte(ticket)) != m.previewHash || len(preview.Recipients) != 1 {
				t.Fatal("bind the first signed own-device preview", err)
			}
			proposal, err := store.Open(encrypted, layerProposalAAD(m.preview))
			if err != nil || configurationHash(proposal) != preview.DraftHash {
				t.Fatal("bind the exact retained proposal bytes", err)
			}
			proposalHash := identity.Hash(proposal)
			clear(proposal)
			service, ok := profile["serviceAuthority"].(string)
			if !ok {
				t.Fatal("expected independent fixture bootstrap authority")
			}
			a := LocalTrialConfigAdmission{
				ID: m.admission, Actor: m.actor, Action: localtrial.Action, PreviewID: m.preview, PreviewHash: m.previewHash,
				Owner: m.owner, GrantHash: m.grant, GrantIncarnation: m.incarnation, CapabilitiesHash: preview.Recipients[0].CapabilitiesHash,
				CreatedAtMs: plan.created, TrialUntilMs: plan.trialUntil, RestoreUntilMs: plan.restoreUntil,
				Binding: localtrial.CurrentBinding{
					TrialID: m.trial, OwnDevice: m.device, KeyThumbprint: m.key, ServiceAuthority: service, AuthorizationBinding: binding,
					SecurityEpoch: m.epoch, RevocationFloor: m.policyFloor, BaselinePolicyRevision: m.baselineRevision,
					BaselineEnvelopeHash: m.envelopeHash, BaselineContentHash: m.contentHash, ProposalHash: proposalHash,
					TrialAuthorityNotBeforeMs: m.requestedAt, TrialAuthorityUntilMs: plan.trialAuthority,
					BaselineNotBeforeMs: m.baselineNotBefore, BaselineOfflineUntilMs: m.baselineOffline, BaselineAuthorityUntilMs: verified.UntilMs,
				},
			}
			scope := LocalTrialConfigScope{AdmissionID: m.admission, ServiceAuthority: service, ClockPolicyHash: clockPolicy.hash,
				ClockVersion: clockPolicy.version, TrialMs: clockPolicy.trialMs, ReserveMs: clockPolicy.reserveMs}
			authority, err := NewAuthenticatedLocalTrialConfigAuthority(ctx, store, f.control.Verifier, f.epoch,
				f.control.Origin, f.control.AssuranceACR, f.configRoots, client, scope)
			if err != nil {
				t.Fatal("set up original proof, clock, bootstrap and Enrollment verification", err)
			}
			base := &joinedTrialAuthority{authority: authority, baseline: client, metadata: m,
				plan: plan, expect: expect, verified: verified, admission: a}
			retention, err := NewSQLLocalTrialConfigRetention(ctx, fixtureSigner)
			if err != nil {
				t.Fatal("use the existing restricted CONFIG retention", err)
			}
			approver, err := NewLocalTrialConfigApprover(ctx, store, f.n.authority.Sources, f.control.Origin, f.configRoots, base, retention)
			if err != nil {
				t.Fatal("construct CONFIG approver with the authenticated authority", err)
			}
			before := joinedTrialOrdinarySnapshot(t, m.device)
			if got, err := authority.Capture(ctx, identity.Hash([]byte("other admission")), f.now()); err == nil || got != (LocalTrialConfigAdmission{}) {
				t.Fatal("different operation obtained the current admission")
			}
			switch name {
			case "independent-policy-and-support-bounds":
				checkJoinedTrialBaselineDomains(t, base, f.now)
				clockCount(0)
			case "signed-first-retry-and-registry-withdrawal":
				checkJoinedTrialConfigSigning(t, approver, base, f.now)
				clockCount(1)
			case "registry-replaced-after-capture":
				base.afterCapture = func() { replaceJoinedTrialRegistry(t, m.device) }
				if got, err := approver.Approve(ctx, m.admission, f.now()); !errors.Is(err, enrollment.ErrDenied) || got != (LocalTrialConfigApproval{}) || base.locked != 1 {
					t.Fatal("changed registry escaped the same-transaction bootstrap fence", err)
				}
				var count int
				if err := fixtureOwner.QueryRowContext(ctx, `SELECT count(*) FROM managed_local_trial_config_retentions WHERE id=$1`, m.admission).Scan(&count); err != nil || count != 0 {
					t.Fatal("stale bootstrap created a retained CONFIG effect", err)
				}
				clockCount(0)
			default:
				approved, err := approver.Approve(ctx, m.admission, f.now())
				if err != nil || approved.ApprovalHash == "" || approved.Trial.TrialID != m.trial || base.locked < 3 {
					t.Fatal("first admitted v2 witness did not reach exact CONFIG retention", err)
				}
				retainedHash := func() string {
					t.Helper()
					var fingerprint string
					if err := fixtureOwner.QueryRowContext(ctx, `SELECT ciphertext_hash FROM managed_local_trial_config_retentions WHERE id=$1`, m.admission).Scan(&fingerprint); err != nil || fingerprint == "" {
						t.Fatal("read the first encrypted CONFIG artifact fingerprint", err)
					}
					return fingerprint
				}
				retained := retainedHash()
				if again, err := approver.Approve(ctx, m.admission, f.now()); err != nil || again != approved || retained != retainedHash() {
					t.Fatal("exact retry changed CONFIG approval or the first ciphertext", err)
				}
				clockCount(1)
				checkRetainedTrialAuthority(t, f, authority, a)
			}
			if after := joinedTrialOrdinarySnapshot(t, m.device); after != before {
				t.Fatal("trial CONFIG altered ordinary publication or activation state")
			}
		})
	}
}
