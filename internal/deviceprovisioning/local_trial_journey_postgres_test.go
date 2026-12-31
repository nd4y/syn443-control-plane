//go:build postgres

package deviceprovisioning

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/bootstrap"
	"github.com/nd4y/syn443-control-plane/internal/configuration"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
	"github.com/nd4y/syn443-control-plane/internal/localtrial"
	"github.com/nd4y/syn443-control-plane/internal/policy"
)

// Pin both actual CompileNetwork documents. The candidate must be byte-for-byte
// the single-hop input of Android's TestTrialServiceRouteKotlinCandidate. The
// direct definition is unused, TCP goes to the only proxy and UDP is dropped.
const (
	trialJourneyPrefix = `{"dns":{"final":"syn443_dns_system","rules":[],"servers":[{"tag":"syn443_dns_system","type":"local"}],` +
		`"strategy":"prefer_ipv4"},"outbounds":[{"type":"direct","tag":"direct"},`
	trialJourneyProxy = `{"server":"proxy.example.invalid","server_port":443,"tag":"proxy","type":"http"}],` +
		`"route":{"final":"proxy","rules":[{"action":"reject","method":"drop","network":["udp"]}]}}`
	trialJourneyBaseline  = trialJourneyPrefix + `{"server":"proxy.example.invalid","server_port":443,"tag":"alias","type":"http"},` + trialJourneyProxy
	trialJourneyCandidate = trialJourneyPrefix + trialJourneyProxy
)

// The operator installs a single public descriptor before the device sees the
// policy. Only the pinned anchor is shared with the simulated device initially.
func trialJourneyBootstrap(t *testing.T, f *trialAdmissionFixture) (map[string]any, map[string]*ecdsa.PublicKey, int64) {
	t.Helper()
	public := func(key *ecdsa.PublicKey) string {
		t.Helper()
		value, err := bootstrap.Public(key)
		if err != nil {
			t.Fatal("encode synthetic public root")
		}
		return value
	}
	key := trialOwnerKey(t)
	defer key.D.SetInt64(0)
	anchor := bootstrap.Anchor{ID: "journey-anchor", SPKI: public(&key.PublicKey), Epoch: 1}
	at := f.now()
	admin := bootstrap.AdminBootstrap{Issuer: f.n.f.v.p.Issuer, ClientID: bootstrap.AdminClientID,
		Audience: bootstrap.AdminAudience, APIOrigin: f.control.Origin, AssuranceACR: f.control.AssuranceACR}
	service, ok := f.device.Invitations.(*invitation.DeviceService)
	if !ok || service == nil {
		t.Fatal("expected the enrolled invitation service")
	}
	d := bootstrap.Descriptor{
		SchemaVersion: 1, Audience: "syn443-client-bootstrap", RootEpoch: 1, Revision: 7,
		ServiceID: service.ServiceID, Issuer: admin.Issuer, ClientID: "syn443-android",
		APIOrigin: f.device.Origin, ControlPanelOrigin: f.device.Origin, AdminBootstrap: &admin,
		Roots: map[string]string{
			"fixture-root":  public(f.device.Roots["fixture-root"]),
			"joined-policy": public(f.device.Roots["joined-policy"]),
		},
		IssuedAt: at.Unix(), NotBefore: at.Unix(), Expires: at.Add(3 * time.Minute).Unix(),
	}
	signed, err := bootstrap.SignDescriptor(d, anchor, key, at)
	if err != nil {
		t.Fatal("sign the expected installation")
	}
	owner, err := json.Marshal(map[string]any{"schemaVersion": 1, "publicAnchor": anchor, "descriptors": []string{signed}})
	if err != nil {
		t.Fatal("encode public discovery settings")
	}
	discovery, err := bootstrap.ParseServiceDiscovery(owner, f.now)
	if err != nil {
		t.Fatal("install public discovery in the fixture")
	}
	w := httptest.NewRecorder()
	discovery.Wrap(http.NotFoundHandler()).ServeHTTP(w, httptest.NewRequest(http.MethodGet, bootstrap.ServiceDiscoveryPath+d.ServiceID, nil))
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "application/jose" || w.Header().Get("Cache-Control") != "no-store" ||
		w.Body.String() != signed {
		t.Fatal("fetch the exact public service descriptor", w.Code)
	}
	installed, floor, err := bootstrap.VerifyDescriptor(w.Body.String(), anchor, bootstrap.Floor{}, f.now())
	if err != nil || installed.ServiceID != d.ServiceID || installed.APIOrigin != f.device.Origin ||
		installed.AdminBootstrap == nil || *installed.AdminBootstrap != admin ||
		installed.APIOrigin != installed.ControlPanelOrigin || installed.APIOrigin != installed.AdminBootstrap.APIOrigin {
		t.Fatal("device, panel and administrator must share the signed preflight origin")
	}
	roots, err := enrollment.PublicRoots(enrollment.Config{Roots: installed.Roots})
	if err != nil || len(roots) != 2 || roots["fixture-root"] == nil || roots["joined-policy"] == nil ||
		roots["fixture-root"].Equal(roots["joined-policy"]) {
		t.Fatal("expected independent baseline and trial public keys")
	}
	authority, err := bootstrap.VerifyDeviceBootstrapAuthority(w.Body.String(), anchor, floor, f.now())
	if err != nil {
		t.Fatal("verify installed bootstrap authority")
	}
	raw, err := json.Marshal(anchor)
	if err != nil {
		t.Fatal("encode public anchor")
	}
	canonical, err := policy.Canonical(raw)
	if err != nil {
		t.Fatal("canonical public anchor")
	}
	anchorHash := identity.Hash(canonical)
	_, err = fixtureOwner.ExecContext(t.Context(), `INSERT INTO managed_local_trial_expected_bootstraps
 (device,owner,key_thumbprint,registry_revision,service_id,descriptor_revision,descriptor_hash,descriptor,anchor,anchor_hash,service_authority,profile_hash)
 VALUES($1,$2,$3,1,$4,$5,$6,$7,$8,$9,$10,$11)`, f.n.target.Device, f.n.target.Owner, f.n.target.Thumbprint,
		floor.ServiceID, floor.Revision, floor.Hash, signed, canonical, anchorHash, authority, identity.Hash([]byte("journey profile "+floor.Hash+authority)))
	if err != nil {
		t.Fatal("register the expected public installation in the disposable database")
	}
	return map[string]any{"serviceId": floor.ServiceID, "descriptorRevision": floor.Revision, "descriptorHash": floor.Hash,
		"anchorHash": anchorHash, "serviceAuthority": authority}, roots, installed.Expires * 1000
}

// Use the original administrator's signed POSTs and the public result, not a
// fixture owner read of the queue, preview ticket or proposal ciphertext.
func trialJourneyPreview(t *testing.T, f *trialAdmissionFixture, p LayerProposal, publisher *ConfigurationPublisher) (configuration.Preview, string) {
	t.Helper()
	call := func(action, id string, input any) ConfigurationRequestView {
		t.Helper()
		payload, err := json.Marshal(input)
		if err != nil {
			t.Fatal("encode administrator payload")
		}
		raw, err := json.Marshal(invitation.Envelope{Version: 1, Action: action, RequestID: id, Payload: payload})
		if err != nil {
			t.Fatal("encode administrator request")
		}
		w := httptest.NewRecorder()
		f.api.ServeHTTP(&trialDeadlineRecorder{ResponseRecorder: w}, f.rawControlRequest(t, raw))
		var result ConfigurationRequestView
		if w.Code != http.StatusOK || identity.DecodeConfiguration(w.Body.Bytes(), &result) != nil {
			t.Fatal("expected an authenticated configuration response", action, w.Code)
		}
		return result
	}
	// Preserve the active template and its system DNS. A one-hop candidate
	// cannot include an unused second definition of the same upstream.
	layer := p.Bundles[0].Layers[0]
	layer.Changes = append([]configuration.Change(nil), layer.Changes...)
	for i, change := range layer.Changes {
		if change.Path != "/graph" {
			continue
		}
		var graph configuration.Graph
		if change.Operation != "set" || json.Unmarshal(change.Value, &graph) != nil || graph.Final != "proxy" ||
			len(graph.Profiles) != 2 || graph.Profiles["proxy"] != f.n.ref || graph.Profiles["alias"] != f.n.ref {
			t.Fatal("expected two references to the original HTTP profile")
		}
		delete(graph.Profiles, "alias")
		value, err := json.Marshal(graph)
		if err != nil {
			t.Fatal("encode the proposed single-proxy graph")
		}
		layer.Changes[i].Value = value
	}
	p.Bundles[0].Layers = []configuration.Layer{layer}
	id := identity.Hash([]byte("journey preview request"))
	queued := call("configuration.preview.request", id, configurationPreviewInput{p})
	if queued.State != "queued" || queued.ID != identity.Hash([]byte(f.n.actor.ID+"\x00"+id)) || id == f.requestID {
		t.Fatal("preview was not queued under its original request")
	}
	if err := publisher.RunOnce(t.Context(), f.now()); err != nil {
		t.Fatal("project queued preview")
	}
	ready := call("configuration.request.get", identity.Hash([]byte("journey preview read")), map[string]string{"id": queued.ID})
	var result ConfigurationPreviewResult
	if ready.ID != queued.ID || ready.State != "ready" || identity.DecodeConfiguration(ready.Result, &result) != nil || result.PreviewID != queued.ID {
		t.Fatal("read the original preview through the control API")
	}
	preview, err := configuration.VerifyPreview(t.Context(), result.Ticket, f.configRoots, f.control.Origin, f.n.actor.ID, f.now())
	if err != nil || !reflect.DeepEqual(preview, result.Preview) || preview.RequestID != id || preview.TargetKind != "device" ||
		preview.TargetID != f.n.target.Device || len(preview.Recipients) != 1 {
		t.Fatal("expected one signed recipient for the original administrator request")
	}
	recipient := preview.Recipients[0]
	proposal, err := json.Marshal(p)
	if err != nil || preview.DraftHash != configurationHash(proposal) || recipient.Device != f.n.target.Device ||
		recipient.Owner != f.n.target.Owner || recipient.Thumbprint != f.n.target.Thumbprint || recipient.GrantHash != f.n.target.GrantHash {
		t.Fatal("the signed preview changed the proposal or enrolled holder")
	}
	f.request = localtrial.AdmissionRequest{SchemaVersion: 1, TrialID: identity.Hash([]byte("journey trial")),
		PreviewID: result.PreviewID, PreviewHash: identity.Hash([]byte(result.Ticket))}
	return preview, identity.Hash(proposal)
}

func TestLocalTrialJourneyFromConfirmedDeviceToBoundReviewAndDelivery(t *testing.T) {
	runConfirmedTrialJourney(t, false, false, nil, false, false)
}

func TestLocalTrialJourneyWithCommittedAdmissionRouter(t *testing.T) {
	runConfirmedTrialJourney(t, true, false, nil, false, false)
}

func TestLocalTrialJourneyWithIndependentReaders(t *testing.T) {
	runConfirmedTrialJourney(t, true, true, nil, false, false)
}

func TestLocalTrialJourneyWithPreparedOwners(t *testing.T) {
	runConfirmedTrialJourney(t, true, true, trialPreparationOwners, false, false)
}

func TestLocalTrialJourneyWithMutuallyAuthenticatedOwners(t *testing.T) {
	runConfirmedTrialJourney(t, true, true, trialPreparationOwners, true, false)
}

func TestLocalTrialJourneyWithMutuallyAuthenticatedDelivery(t *testing.T) {
	runConfirmedTrialJourney(t, true, true, trialPreparationOwners, true, true)
}

func TestLocalTrialJourneyWithOwnerFactories(t *testing.T) {
	runConfirmedTrialJourney(t, true, true, trialOwnerFactoryStages, true, true)
}

func TestLocalTrialJourneyWithPrivateProcesses(t *testing.T) {
	runConfirmedTrialJourney(t, false, false, nil, false, false, newTrialProcessLab(t))
}

func runConfirmedTrialJourney(t *testing.T, routed, independent bool,
	owners func(*testing.T, *authenticatedTrialPolicyFixture) (LocalTrialPreparationStage, LocalTrialPreparationStage),
	transport, deliveryTransport bool, process ...*trialProcessLab) {
	t.Helper()
	isolated := len(process) == 1
	if len(process) > 1 || isolated && (process[0] == nil || routed || independent || transport || deliveryTransport || owners != nil) {
		t.Fatal("independent process journey cannot install in-process owners")
	}
	automatic := owners != nil || isolated
	// Use a normal publication and a single advancing clock from the start.
	started := time.Now()
	var grant *fixture
	var verifier invitation.Verifier
	var access string
	if isolated {
		issuer, actual, mint := trialProcessIssuer(t, process[0])
		verifier = actual
		grant = newFixtureForIssuer(t, issuer)
		// Synchronize the fixture with the advancing system clock of all six
		// processes. Do not truncate a later observation or widen a deadline.
		started = grant.now
		access = mint(grant)
	} else {
		grant = newFixture(t)
	}
	grant.grantEpoch, grant.grantFloor = 7, 1
	n, control, proposal, publisher := layerPublisherForNetwork(t, networkFixtureWithGrant(t, grant))
	// Sign the administrative preview and admission for the same HTTPS
	// origin as service discovery and the enrolled device API.
	control.Origin, publisher.Origin = n.publisher.Origin, n.publisher.Origin
	if isolated {
		// Use discovery and JWKS for both the public API and the preview worker.
		control.Verifier, publisher.Verifier = verifier, verifier
	}
	f := newTrialDeviceSession(t, n, control, publisher, started)
	f.processToken = access
	installTrialPolicyDefinitions(t)
	x := &authenticatedTrialPolicyFixture{f: f, policyKey: trialOwnerKey(t)}
	defer x.policyKey.D.SetInt64(0)
	f.device.Roots["joined-policy"] = &x.policyKey.PublicKey
	profile, roots, descriptorUntil := trialJourneyBootstrap(t, f)
	authority := profile["serviceAuthority"].(string)
	f.acknowledgeTrialBaseline(t, roots)
	if f.baseline.SecurityEpoch != 7 || f.baseline.RevocationFloor != 1 || n.actor.ID == n.target.Owner {
		t.Fatal("expected the ordinary signed grant and separate device and administrator identities")
	}
	baseline := f.baseline
	if baseline.EngineConfigB64 != base64.RawURLEncoding.EncodeToString([]byte(trialJourneyBaseline)) ||
		baseline.Operation != "configure" || baseline.AlgorithmRevision != "m1-local-v1" || baseline.DecisionBundle != "" ||
		len(baseline.Activation.Checks) != 1 || !baseline.Activation.Checks[0].Required || baseline.Activation.Checks[0].Type != "https_204" {
		t.Fatal("expected the static baseline with its required HTTPS recovery check")
	}
	ordinary := joinedTrialOrdinarySnapshot(t, n.target.Device)
	preview, proposalHash := trialJourneyPreview(t, f, proposal, publisher)
	intent, err := localtrial.AdmissionIntentHash(control.Origin, n.actor.ID, f.requestID, f.request)
	if err != nil {
		t.Fatal("derive administrator intent before witness creation")
	}
	x.id = identity.Hash([]byte(localtrial.Action + "\x00" + n.actor.ID + "\x00" + f.requestID))
	var peers *trialPreparationPeers
	var services *trialProcesses
	if automatic {
		x.bindTrialPolicyOwners(t, trialClockPolicyForTest(1, 30_000, 60_000), authority, nil)
		enableTrialReady(t, control)
		var config, policy LocalTrialPreparationStage
		if isolated {
			services = startTrialProcesses(t, process[0], x, authority)
			config, policy = services.config, services.policy
		} else {
			config, policy = owners(t, x)
		}
		if transport {
			config, policy, peers = startTrialPreparationPeers(t, f.now, config, policy, false)
		}
		if err := control.InstallLocalTrialPreparation(config, policy); err != nil {
			t.Fatal("install distinct owners", err)
		}
		if isolated && control.EnableLocalTrialLaunch(t.Context()) != nil {
			t.Fatal("require explicit launch on peer-backed installation")
		}
	}

	if err = f.device.InstallLocalTrialBootstrapWitness(t.Context(), f.epoch); err != nil {
		t.Fatal("install the device witness on this fixture only")
	}
	x.witness = trialBootstrapWitnessBody(t, f, profile)
	post := func(path string) *httptest.ResponseRecorder {
		return f.deviceCall(t, http.MethodPost, path, x.witness, n.f.phone, true)
	}
	witness := readTrialBootstrapWitnessReply(t, post(trialWitnessPath), 2)
	if witness.ExpiresAtMs <= f.now().UnixMilli() || witness.ExpiresAtMs > min(descriptorUntil, f.baseline.OfflineUntilMs) {
		t.Fatal("witness exceeded the installed descriptor or baseline")
	}
	f.request.WitnessID = witness.WitnessID

	// A genuine proof over a different request ID must not use the witness,
	// even though every other field and both identities remain unchanged.
	wrong := httptest.NewRecorder()
	f.api.ServeHTTP(&trialDeadlineRecorder{ResponseRecorder: wrong}, f.controlRequest(t, f.request, identity.Hash([]byte("journey unrelated admission"))))
	if wrong.Code != http.StatusForbidden {
		t.Fatal("unexpected response to mismatched admission request ID", wrong.Code)
	}
	f.counts(t, 1, 0, 1)
	if transport {
		peers.check(t, 0, 0, false)
	}
	before := f.now().UnixMilli()
	admission := trialAdmissionView(t, f.call(t))
	after := f.now().UnixMilli()
	if automatic {
		x.check(t, 1, 1, 1)
	}
	if transport {
		peers.check(t, 1, 1, false)
	}
	committed := trialReviewAudit(t)
	retry := trialAdmissionView(t, f.call(t))
	if transport {
		peers.check(t, 1, 2, false)
	}
	if trialReviewAudit(t) != committed {
		t.Fatal("exact retry changed the committed audit")
	}
	if admission.AdmissionID != x.id || retry.AdmissionID != x.id || retry.ExpiresAtMs != admission.ExpiresAtMs ||
		admission.ExpiresAtMs > min(preview.ExpiresAtMs, witness.ExpiresAtMs) || admission.ExpiresAtMs <= after+30_000 {
		t.Fatal("admission retry changed the original operation or deadlines")
	}
	f.counts(t, 1, 1, 2)

	// These are the separate internal owners, never device signing endpoints.
	if !automatic {
		x.bindTrialPolicyOwners(t, trialClockPolicyForTest(1, 30_000, 60_000), authority, nil)
	}
	if x.ordinary != ordinary {
		t.Fatal("the preview or admission altered active configuration")
	}
	c := &trialDeliveryCase{x: x}
	if isolated {
		services.stopSigners()
		// Only the two external roles may issue in this test. Never repair
		// missing output via the in-process signing helpers used by other cases.
		c.issuer, _ = x.issuer(t, control.Verifier)
		x.signer.key.D.SetInt64(0)
		c.issuer.key.D.SetInt64(0)
		x.policyKey.D.SetInt64(0)
		saved, readErr := c.issuer.owner.Current(t.Context(), x.id, f.now())
		if readErr != nil || saved.Approval.Compact == "" || saved.Permit.Compact == "" || saved.Permit.Compact == saved.Approval.Compact {
			t.Fatal("expected independently retained first signatures")
		}
		c.approval.Compact = saved.Approval.Compact
		c.permit = saved.Permit.Compact
	} else {
		c.approval = x.approve(t)
		x.signer.key.D.SetInt64(0)
		c.issuer, _ = x.issuer(t, control.Verifier)
		c.issue(t)
	}
	if automatic && trialReviewAudit(t) != committed {
		t.Fatal("owners did not finish in the admitting call")
	}
	var reader *LocalTrialDelivery
	var source enrollment.LocalTrialDeliverySource
	if isolated {
		source = services.delivery
	} else {
		reader = c.reader(t)
		source = reader
	}
	var opened atomic.Int32
	var deliveryPeer *trialDeliveryTransportPeer
	if routed {
		if !automatic {
			enableTrialReady(t, control)
		}
		var fresh LocalTrialReaderFactory
		if independent {
			fresh = trialReaderInputsFor(x).factory(t)
			if x.signer.key.D.Sign() != 0 || c.issuer.key.D.Sign() != 0 {
				t.Fatal("signing owners still active")
			}
			x.policyKey.D.SetInt64(0)
		}
		var firstOpened atomic.Pointer[LocalTrialDelivery]
		router, bindErr := NewLocalTrialRouter(control, func(ctx context.Context, id string) (*LocalTrialDelivery, error) {
			if ctx.Err() != nil || id != x.id {
				return nil, enrollment.ErrDenied
			}
			opened.Add(1)
			if fresh != nil {
				current, err := fresh(ctx, id)
				if err != nil || current == nil || current == reader || firstOpened.Swap(current) == current {
					return nil, enrollment.ErrDenied
				}
				return current, nil
			}
			return reader, nil
		})
		if bindErr != nil {
			t.Fatal("bind issued admission route", bindErr)
		}
		source = router
		if deliveryTransport {
			source, deliveryPeer = startTrialDeliveryTransportPeer(t, f.now, router, false)
		}
	}
	if err := f.device.InstallLocalTrialDelivery(t.Context(), source); err != nil {
		t.Fatal("install the reader on this fixture only")
	}
	audit := trialReviewAudit(t)
	review := post(trialReviewPath)
	if deliveryTransport {
		deliveryPeer.check(t, 1, false)
		if opened.Load() != 1 {
			t.Fatal("review must open its own authenticated reader")
		}
	}
	var r struct {
		SchemaVersion            int    `json:"schemaVersion"`
		AdmissionID              string `json:"admissionId"`
		AdminIntentHash          string `json:"adminIntentHash"`
		PreviewHash              string `json:"previewHash"`
		ProposalHash             string `json:"proposalHash"`
		AuthorizationBinding     string `json:"authorizationBinding"`
		CandidateContentHash     string `json:"candidateContentHash"`
		CreatedAtMs              int64  `json:"createdAtMs"`
		TrialUntilMs             int64  `json:"trialUntilMs"`
		RestoreUntilMs           int64  `json:"restoreUntilMs"`
		TrialAuthorityUntilMs    int64  `json:"trialAuthorityUntilMs"`
		BaselineAuthorityUntilMs int64  `json:"baselineAuthorityUntilMs"`
	}
	authorization := identity.Hash([]byte(n.target.Thumbprint + "\x00" + n.target.GrantHash))
	if review.Code != http.StatusOK || review.Header().Get("Cache-Control") != "no-store" ||
		review.Header().Get("Content-Type") != "application/json" || review.Body.Len() > 1024 ||
		identity.DecodeConfiguration(review.Body.Bytes(), &r) != nil || r.SchemaVersion != 1 ||
		r.AdmissionID != x.id || r.AdminIntentHash != intent || r.PreviewHash != f.request.PreviewHash ||
		r.ProposalHash != proposalHash || r.AuthorizationBinding != authorization || r.CreatedAtMs < before || r.CreatedAtMs > after ||
		r.TrialUntilMs != r.CreatedAtMs+30_000 || r.RestoreUntilMs != r.TrialUntilMs+60_000 ||
		r.TrialAuthorityUntilMs <= r.TrialUntilMs || r.TrialAuthorityUntilMs > admission.ExpiresAtMs ||
		r.TrialUntilMs >= descriptorUntil || r.BaselineAuthorityUntilMs <= r.RestoreUntilMs ||
		r.BaselineAuthorityUntilMs > f.baseline.OfflineUntilMs {
		t.Fatal("review changed the original admission, proposal, authorization or mobile windows", review.Code)
	}
	canonical, err := json.Marshal(r)
	if err != nil || !bytes.Equal(canonical, review.Body.Bytes()) {
		t.Fatal("expected exactly the compact device review")
	}

	// Derive the device's expected trial without inspecting any permit claims.
	expected := localtrial.Trial{
		SchemaVersion: 1, Action: localtrial.Action, Completion: localtrial.Completion,
		TrialID: f.request.TrialID, TargetDevice: n.target.Device, KeyThumbprint: n.target.Thumbprint,
		ServiceAuthority: authority, AuthorizationBinding: authorization, SecurityEpoch: f.baseline.SecurityEpoch,
		RevocationFloor: f.baseline.RevocationFloor, BaselinePolicyRevision: f.baseline.Revision,
		BaselineEnvelopeHash: f.envelopeHash, BaselineContentHash: f.baseline.ContentHash,
		CandidateContentHash: r.CandidateContentHash, ProposalHash: proposalHash, CreatedAtMs: r.CreatedAtMs,
		TrialUntilMs: r.TrialUntilMs, RestoreUntilMs: r.RestoreUntilMs,
	}
	current := localtrial.CurrentBinding{
		TrialID: f.request.TrialID, OwnDevice: n.target.Device, KeyThumbprint: n.target.Thumbprint,
		ServiceAuthority: authority, AuthorizationBinding: authorization, SecurityEpoch: f.baseline.SecurityEpoch,
		RevocationFloor: f.baseline.RevocationFloor, BaselinePolicyRevision: f.baseline.Revision,
		BaselineEnvelopeHash: f.envelopeHash, BaselineContentHash: f.baseline.ContentHash,
		CandidateContentHash: r.CandidateContentHash, ProposalHash: proposalHash,
		TrialAuthorityNotBeforeMs: before, TrialAuthorityUntilMs: r.TrialAuthorityUntilMs,
		BaselineNotBeforeMs: f.baseline.NotBeforeMs, BaselineOfflineUntilMs: f.baseline.OfflineUntilMs,
		BaselineAuthorityUntilMs: r.BaselineAuthorityUntilMs,
	}
	window := localtrial.Window{LowerMs: f.now().UnixMilli()}
	delivery := post(trialDeliveryPath)
	window.UpperMs = f.now().UnixMilli()
	defer clear(delivery.Body.Bytes())
	var issued struct {
		SchemaVersion int    `json:"schemaVersion"`
		Permit        string `json:"permit"`
		Candidate     string `json:"candidate"`
	}
	if delivery.Code != http.StatusOK || delivery.Header().Get("Content-Type") != "application/json" ||
		delivery.Header().Get("Cache-Control") != "no-store" || identity.DecodeConfiguration(delivery.Body.Bytes(), &issued) != nil ||
		issued.SchemaVersion != 1 || issued.Permit != c.permit {
		t.Fatal("delivery did not return the original permit", delivery.Code)
	}
	candidate, err := base64.RawURLEncoding.Strict().DecodeString(issued.Candidate)
	defer clear(candidate)
	if err != nil || base64.RawURLEncoding.EncodeToString(candidate) != issued.Candidate ||
		localtrial.MatchCompiledCandidate(expected, candidate) != nil {
		t.Fatal("delivered bytes do not match the reviewed candidate")
	}
	if expected.CandidateContentHash == baseline.ContentHash || !bytes.Equal(candidate, []byte(trialJourneyCandidate)) {
		t.Fatal("expected the exact Android preflight route without the baseline alias")
	}
	claims, err := policy.VerifyLocalTrialPermit(issued.Permit, expected, current, window, roots)
	if err != nil || claims.Trial != expected {
		t.Fatal("verify the device permit using only the installed descriptor and original evidence")
	}
	late := window
	late.UpperMs = expected.TrialUntilMs
	if _, err := policy.VerifyLocalTrialPermit(issued.Permit, expected, current, late, roots); err == nil {
		t.Fatal("the recovery reserve extended the trial")
	}

	// Independently pin the protected first approval, its clock and the exact
	// delivered permit to the same retained admission on the server side.
	first, err := c.issuer.owner.Current(t.Context(), x.id, f.now())
	if err != nil || first.Approval.Compact != c.approval.Compact || first.Permit.Compact != issued.Permit ||
		first.Admission.ID != x.id || first.Admission.PreviewID != f.request.PreviewID || first.Trial != expected ||
		first.Admission.Binding.TrialAuthorityUntilMs != r.TrialAuthorityUntilMs ||
		first.Admission.Binding.BaselineAuthorityUntilMs != r.BaselineAuthorityUntilMs {
		t.Fatal("the signed first records diverged from the reviewed admission")
	}
	binding, err := first.binding(x.id, f.now())
	if err != nil {
		t.Fatal("bind original CONFIG approval")
	}
	verified, err := policy.VerifyLocalTrialIssuance(issued.Permit, first.Approval.Compact, expected, binding, window, x.roots, roots)
	if err != nil || verified.Claims != claims {
		t.Fatal("verify both first signatures and issuance order")
	}
	f.counts(t, 1, 1, 2)
	c.checkReviewUnchanged(t, audit)
	if transport {
		peers.check(t, 1, 2, false)
	}
	if deliveryTransport {
		deliveryPeer.check(t, 2, false)
	}
	if isolated {
		// Confirmation needs a fresh proof and a second closed read. The
		// exact bytes and deadlines cannot change when the signers are offline.
		for _, check := range []struct {
			path     string
			original []byte
		}{
			{trialReviewPath, review.Body.Bytes()}, {trialDeliveryPath, delivery.Body.Bytes()},
		} {
			repeated := post(check.path)
			defer clear(repeated.Body.Bytes())
			if repeated.Code != http.StatusOK || repeated.Header().Get("Cache-Control") != "no-store" ||
				!bytes.Equal(check.original, repeated.Body.Bytes()) {
				t.Fatal("fresh read changed the original response", repeated.Code)
			}
		}
		services.stopReader()
		for _, path := range []string{trialReviewPath, trialDeliveryPath} {
			lost := post(path)
			var failure map[string]string
			if lost.Code != http.StatusServiceUnavailable || identity.DecodeConfiguration(lost.Body.Bytes(), &failure) != nil ||
				len(failure) != 1 || failure["code"] != "temporarily_unavailable" {
				t.Fatal("missing reader returned a route or an unexpected status", lost.Code)
			}
		}
		f.counts(t, 1, 1, 2)
		c.checkReviewUnchanged(t, audit)
	}
	if routed && opened.Load() != 2 {
		t.Fatal("review and delivery did not independently resolve their admission", opened.Load())
	}
}
