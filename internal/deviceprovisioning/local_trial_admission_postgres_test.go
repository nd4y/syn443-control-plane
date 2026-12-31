//go:build postgres

package deviceprovisioning

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/catalog"
	"github.com/nd4y/syn443-control-plane/internal/configuration"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
	"github.com/nd4y/syn443-control-plane/internal/localtrial"
	"github.com/nd4y/syn443-control-plane/internal/policy"
)

const trialWitnessPath = "/v1/device/local-trial/witness"

type trialDeadlineRecorder struct {
	*httptest.ResponseRecorder
	deadline time.Time
}

func (w *trialDeadlineRecorder) SetWriteDeadline(at time.Time) error { w.deadline = at; return nil }

type trialAdmissionFixture struct {
	n            networkFixture
	control      *ConfigurationControl
	device       *enrollment.API
	api          *catalog.API
	session      enrollment.Session
	request      localtrial.AdmissionRequest
	requestID    string
	processToken string
	baseline     policy.Payload
	configRoots  map[string]*ecdsa.PublicKey
	envelopeHash string
	head         atomic.Int64
	offset       atomic.Int64
	started      time.Time
}

func newTrialAdmissionFixture(t *testing.T) *trialAdmissionFixture {
	t.Helper()
	return newTrialAdmissionFixtureWithBaseline(t, nil)
}

func newTrialAdmissionFixtureWithBaseline(t *testing.T, prepareBaseline func(networkFixture)) *trialAdmissionFixture {
	t.Helper()
	started := time.Now()
	return newTrialAdmissionOnNetwork(t, newNetworkFixture(t), started, prepareBaseline)
}

func newTrialAdmissionOnNetwork(t *testing.T, n networkFixture, started time.Time, prepareBaseline func(networkFixture)) *trialAdmissionFixture {
	t.Helper()
	n, c, p, publisher := layerPublisherForNetwork(t, n)
	if prepareBaseline != nil {
		prepareBaseline(n)
	}
	preview := prepareLayerPreview(t, n, c, p, publisher, "synthetic real trial preview")
	f := newTrialDeviceSession(t, n, c, publisher, started)
	// Keep one advancing fixture clock across preview production and consumption.
	// Resetting it after setup could put the exact signed IssuedAt in the future.
	if _, err := configuration.VerifyPreview(t.Context(), preview.Ticket, f.configRoots, c.Origin, n.actor.ID, f.now()); err != nil {
		t.Fatal("exact first preview at advancing fixture clock", err)
	}
	f.request = localtrial.AdmissionRequest{SchemaVersion: 1, TrialID: identity.Hash([]byte("synthetic trial admission")), PreviewID: preview.PreviewID, PreviewHash: identity.Hash([]byte(preview.Ticket)), WitnessID: identity.Hash([]byte("not issued yet"))}
	f.acknowledgeTrialBaseline(t, f.device.Roots)
	return f
}

func newTrialDeviceSession(t *testing.T, n networkFixture, c *ConfigurationControl, publisher *ConfigurationPublisher, started time.Time) *trialAdmissionFixture {
	t.Helper()
	for _, definition := range LocalTrialAdmissionOwnerDefinitions() {
		if _, err := fixtureOwner.Exec(definition); err != nil {
			t.Fatal("explicit trial admission install", err)
		}
	}
	if _, err := fixtureOwner.Exec(`TRUNCATE managed_support_status_epoch; INSERT INTO managed_support_status_epoch VALUES(true,7)`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := fixtureOwner.Exec(`TRUNCATE managed_support_status_epoch`); err != nil {
			t.Error(err)
		}
	})
	if _, err := fixtureOwner.Exec(`INSERT INTO catalog_acl(actor,action,target_kind,target_id,expires) VALUES($1,$2,'device',$3,$4)`, n.actor.ID, localtrial.Action, n.target.Device, n.f.now.Add(3*time.Minute).Unix()); err != nil {
		t.Fatal(err)
	}
	raw, status := n.f.deviceCall(t, n.deviceStore, "/v1/invitations/complete", n.claim, identity.Hash([]byte("synthetic trial session")))
	var complete invitation.Completion
	if status != http.StatusOK || identity.Decode(raw, &complete, true) != nil {
		t.Fatal("real enrolled session", status)
	}
	f := &trialAdmissionFixture{n: n, control: c, device: n.f.invitationAPI(t, n.deviceStore), session: complete.Session, requestID: identity.Hash([]byte("synthetic trial admission request")), started: started}
	f.configRoots = publisher.Roots
	f.head.Store(7)
	f.device.Clock = f.now
	return f
}

func (f *trialAdmissionFixture) acknowledgeTrialBaseline(t *testing.T, roots map[string]*ecdsa.PublicKey) {
	t.Helper()
	n, c := f.n, f.control
	reply := f.deviceCall(t, http.MethodGet, "/v1/device/policy", nil, n.f.phone, true)
	if reply.Code != http.StatusOK {
		t.Fatal("actual signed baseline", reply.Code)
	}
	var verifyErr error
	f.baseline, verifyErr = policy.VerifyBound(reply.Body.String(), roots, n.target.Device, n.target.Thumbprint, f.now())
	if verifyErr != nil || f.baseline.SchemaVersion != 2 {
		t.Fatal("actual v2 baseline required", verifyErr)
	}
	f.envelopeHash = identity.Hash(reply.Body.Bytes())
	report, _ := json.Marshal(enrollment.ActivationReport{Version: 1, PolicyRevision: f.baseline.Revision, EnvelopeHash: f.envelopeHash, ActivationGeneration: 11, Outcome: "committed", ActivePolicyRevision: f.baseline.Revision})
	if got := f.deviceCall(t, http.MethodPost, "/v1/device/policy/status", report, n.f.phone, true); got.Code != http.StatusNoContent {
		t.Fatal("actual acknowledgement", got.Code)
	}
	var err error
	c.LocalTrialAdmission, err = NewLocalTrialAdmissionControl(t.Context(), c.Store.DB, f.epoch, f.configRoots)
	if err != nil {
		t.Fatal(err)
	}
	f.api, err = catalog.NewAPI(n.api, c.Verifier, c.Origin, c.AssuranceACR, false)
	if err != nil {
		t.Fatal(err)
	}
	f.api.Clock = f.now
	f.api.Configurations = c.ControlAction
}
func (f *trialAdmissionFixture) now() time.Time {
	return f.n.f.now.Add(time.Since(f.started)).Add(time.Duration(f.offset.Load()))
}
func (f *trialAdmissionFixture) epoch(context.Context) (int64, error) { return f.head.Load(), nil }
func (f *trialAdmissionFixture) deviceRequest(t *testing.T, method, path string, raw []byte, key *ecdsa.PrivateKey) *http.Request {
	t.Helper()
	r := httptest.NewRequest(method, f.device.Origin+path, bytes.NewReader(raw))
	r.RemoteAddr = "127.0.0.1:41001"
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Authorization", "DPoP "+f.session.AccessToken)
	r.Header.Set("DPoP", signedMethod(t, key, method, f.device.Origin+path, f.session.AccessToken, f.session.Nonce, raw, f.now()))
	return r
}
func (f *trialAdmissionFixture) deviceCall(t *testing.T, method, path string, raw []byte, key *ecdsa.PrivateKey, deadline bool) *httptest.ResponseRecorder {
	t.Helper()
	r := f.deviceRequest(t, method, path, raw, key)
	w := httptest.NewRecorder()
	if deadline {
		f.device.ServeHTTP(&trialDeadlineRecorder{ResponseRecorder: w}, r)
	} else {
		f.device.ServeHTTP(w, r)
	}
	return w
}
func (f *trialAdmissionFixture) witnessBody(t *testing.T, request localtrial.AdmissionRequest, requestID string) []byte {
	t.Helper()
	intent, err := localtrial.AdmissionIntentHash(f.control.Origin, f.n.actor.ID, requestID, request)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(map[string]any{"schemaVersion": 1, "trialId": request.TrialID, "targetDevice": f.n.target.Device, "adminIntentHash": intent,
		"baselinePolicyRevision": f.baseline.Revision, "baselineEnvelopeHash": f.envelopeHash, "baselineActivationGeneration": 11})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
func (f *trialAdmissionFixture) witness(t *testing.T) []byte {
	t.Helper()
	if err := f.device.InstallLocalTrialWitness(t.Context(), f.epoch); err != nil {
		t.Fatal("restricted opt-in", err)
	}
	raw := f.witnessBody(t, f.request, f.requestID)
	reply := f.deviceCall(t, http.MethodPost, trialWitnessPath, raw, f.n.f.phone, true)
	var view struct {
		SchemaVersion int    `json:"schemaVersion"`
		WitnessID     string `json:"witnessId"`
		ExpiresAtMs   int64  `json:"expiresAtMs"`
	}
	if reply.Code != http.StatusOK || identity.Decode(reply.Body.Bytes(), &view, true) != nil || view.SchemaVersion != 1 || view.WitnessID == "" || reply.Header().Get("Cache-Control") != "no-store" {
		f.logWitnessFailure(t, raw)
		t.Fatal("closed real witness", reply.Code)
	}
	f.request.WitnessID = view.WitnessID
	return raw
}

// Failure-only disposable fixture diagnostic. No identifiers, SQL text, error
// messages, signed bytes or credentials leave this boundary. The original HTTP
// success assertion remains mandatory; this probe never repairs fixture state.
func (f *trialAdmissionFixture) logWitnessFailure(t *testing.T, raw []byte) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	var count int
	if err := fixtureOwner.QueryRowContext(ctx, `SELECT count(*) FROM managed_local_trial_witnesses WHERE trial_id=$1`, f.request.TrialID).Scan(&count); err != nil {
		t.Log("trial witness diagnostic stage=owner_count code=unavailable")
		return
	}
	if count != 1 {
		t.Log("trial witness diagnostic stage=first_record code=absent_or_ambiguous")
		return
	}
	binding, err := f.n.deviceStore.Lookup(ctx, f.session.AccessToken, false)
	if err != nil {
		t.Log("trial witness diagnostic stage=session_lookup code=unavailable")
		return
	}
	tx, err := f.n.deviceStore.DB.BeginTx(ctx, nil)
	if err != nil {
		t.Log("trial witness diagnostic stage=fence_begin code=unavailable")
		return
	}
	defer tx.Rollback()
	id := identity.Hash([]byte("syn443.local-trial-witness/v1\x00" + identity.Hash(raw) + "\x00" + binding.Session))
	var cutoff int64
	err = tx.QueryRowContext(ctx, `SELECT public.managed_local_trial_witness_fence($1,$2,$3,$4,$5)`,
		id, binding.Device, binding.Session, f.head.Load(), f.now().UnixMilli()).Scan(&cutoff)
	code := "ok"
	if err != nil {
		code = "non_sql"
		if state, ok := err.(interface{ SQLState() string }); ok {
			value := state.SQLState()
			valid := len(value) == 5
			for _, ch := range value {
				valid = valid && (ch >= '0' && ch <= '9' || ch >= 'A' && ch <= 'Z')
			}
			if valid {
				code = value
			}
		}
	}
	t.Logf("trial witness diagnostic stage=restricted_fence sqlstate=%s", code)
}

func (f *trialAdmissionFixture) controlRequest(t *testing.T, request localtrial.AdmissionRequest, requestID string) *http.Request {
	t.Helper()
	payload, _ := json.Marshal(request)
	raw, _ := json.Marshal(invitation.Envelope{Version: 1, Action: localtrial.Action, RequestID: requestID, Payload: payload})
	raw, err := policy.Canonical(raw)
	if err != nil {
		t.Fatal(err)
	}
	return f.rawControlRequest(t, raw)
}
func (f *trialAdmissionFixture) rawControlRequest(t *testing.T, raw []byte) *http.Request {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, f.control.Origin+"/v1/control/action", bytes.NewReader(raw))
	r.RemoteAddr = "127.0.0.1:41002"
	r.Header.Set("Content-Type", "application/json")
	access := token
	if f.processToken != "" {
		access = f.processToken
	}
	r.Header.Set("Authorization", "DPoP "+access)
	r.Header.Set("DPoP", signed(t, f.n.f.key, f.control.Origin+"/v1/control/action", access, "", raw, f.now()))
	return r
}
func (f *trialAdmissionFixture) call(t *testing.T) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	f.api.ServeHTTP(&trialDeadlineRecorder{ResponseRecorder: w}, f.controlRequest(t, f.request, f.requestID))
	return w
}
func trialAdmissionView(t *testing.T, w *httptest.ResponseRecorder) localTrialAdmissionView {
	t.Helper()
	var v localTrialAdmissionView
	var fields map[string]json.RawMessage
	if w.Code != http.StatusOK || identity.Decode(w.Body.Bytes(), &v, true) != nil || json.Unmarshal(w.Body.Bytes(), &fields) != nil || len(fields) != 3 || v.SchemaVersion != 1 || v.AdmissionID == "" {
		t.Fatal("only three immutable admission fields", w.Code)
	}
	return v
}
func (f *trialAdmissionFixture) counts(t *testing.T, wantWitness, wantAdmission, wantAudit int) {
	t.Helper()
	var w, a, b int
	err := fixtureOwner.QueryRow(`SELECT (SELECT count(*) FROM managed_local_trial_witnesses),(SELECT count(*) FROM managed_local_trial_admissions),
 (SELECT count(*) FROM catalog_audit WHERE action IN('configuration.local-trial.witness','configuration.local-trial.v1'))`).Scan(&w, &a, &b)
	if err != nil || w != wantWitness || a != wantAdmission || b != wantAudit {
		t.Fatal("exact admission counts", w, a, b, err)
	}
}

func TestLocalTrialAdmissionJoinsRealDeviceAndExactAdminHTTP(t *testing.T) {
	f := newTrialAdmissionFixture(t)
	raw := f.witness(t)
	first := trialAdmissionView(t, f.call(t))
	var initialGeneration int64
	if err := fixtureOwner.QueryRow(`SELECT session_generation FROM managed_local_trial_witnesses`).Scan(&initialGeneration); err != nil || initialGeneration != 0 {
		t.Fatal("fresh unrefreshed session generation", err)
	}
	second := trialAdmissionView(t, f.call(t))
	if first.AdmissionID != second.AdmissionID || first.ExpiresAtMs != second.ExpiresAtMs || first.SchemaVersion != second.SchemaVersion {
		t.Fatal("retry replaced first metadata")
	}
	witnessAgain := f.deviceCall(t, http.MethodPost, trialWitnessPath, raw, f.n.f.phone, true)
	if witnessAgain.Code != http.StatusOK {
		t.Fatal("exact witness retry", witnessAgain.Code)
	}
	f.counts(t, 1, 1, 2)
	var actualOwnerAudits int
	if err := fixtureOwner.QueryRow(`SELECT count(*) FROM catalog_audit x
 JOIN pg_database d ON d.datname=current_database()
 WHERE x.action IN ('configuration.local-trial.witness','configuration.local-trial.v1')
 AND x.service_actor=pg_get_userbyid(d.datdba)`).Scan(&actualOwnerAudits); err != nil || actualOwnerAudits != 2 {
		t.Fatal("audit must retain actual SECURITY DEFINER execution principal", err)
	}
	var owner, actor, intent, hash string
	var epoch, policyEpoch int64
	if err := fixtureOwner.QueryRow(`SELECT w.owner,a.actor,w.intent_hash,a.body_hash,w.security_epoch,w.policy_epoch FROM managed_local_trial_witnesses w
 JOIN managed_local_trial_admissions a ON a.witness_id=w.id`).Scan(&owner, &actor, &intent, &hash, &epoch, &policyEpoch); err != nil || owner != f.n.target.Owner || actor != f.n.actor.ID || owner == actor || epoch != 7 || policyEpoch != f.baseline.SecurityEpoch {
		t.Fatal("independent realms/epochs collapsed", err)
	}
	want, _ := localtrial.AdmissionIntentHash(f.control.Origin, actor, f.requestID, f.request)
	if intent != want || len(hash) != 43 {
		t.Fatal("original intent binding")
	}
	var retained int
	if err := fixtureOwner.QueryRow(`SELECT count(*) FROM managed_local_trial_config_retentions`).Scan(&retained); err != nil || retained != 0 {
		t.Fatal("admission activated CONFIG", err)
	}
}

func TestLocalTrialAdmissionRejectsForeignIntentRecipientAndFreshMFAGaps(t *testing.T) {
	for _, name := range []string{"intent", "preview", "recipient", "actor", "mfa", "purpose", "key"} {
		t.Run(name, func(t *testing.T) {
			f := newTrialAdmissionFixture(t)
			if name == "recipient" {
				var first string
				if err := fixtureOwner.QueryRow(`SELECT ticket FROM managed_configuration_previews WHERE id=$1`, f.request.PreviewID).Scan(&first); err != nil {
					t.Fatal(err)
				}
				preview, err := configuration.VerifyPreview(t.Context(), first, f.configRoots, f.control.Origin, f.n.actor.ID, f.now())
				if err != nil {
					t.Fatal(err)
				}
				preview.TargetID = "synthetic-foreign-device"
				preview.Recipients[0].Device = preview.TargetID
				foreign, err := configuration.SignPreview(t.Context(), preview, "fixture-root", f.n.f.key, f.now())
				if err != nil {
					t.Fatal(err)
				}
				id := identity.Hash([]byte("synthetic signed foreign preview"))
				if _, err = fixtureOwner.Exec(`INSERT INTO managed_configuration_previews(id,actor,request_id,body_hash,body,ticket,issued_at_ms,expires_at_ms)
 SELECT $1,actor,$1,body_hash,body,$2,issued_at_ms,expires_at_ms FROM managed_configuration_previews WHERE id=$3`, id, foreign, f.request.PreviewID); err != nil {
					t.Fatal(err)
				}
				f.request.PreviewID = id
				f.request.PreviewHash = identity.Hash([]byte(foreign))
			}
			f.witness(t)
			switch name {
			case "intent":
				f.requestID = identity.Hash([]byte("different administrative operation"))
			case "preview":
				f.request.PreviewHash = identity.Hash([]byte("different preview"))
			case "actor":
				f.n.f.v.p.Subject = "synthetic-other-admin"
			case "mfa":
				f.n.f.v.p.AuthTime = f.now().Add(-time.Hour).Unix()
			case "purpose":
				f.api.Configurations = nil
			case "key":
				raw := f.witnessBody(t, f.request, f.requestID)
				if got := f.deviceCall(t, http.MethodPost, trialWitnessPath, raw, f.n.f.key, true); got.Code == http.StatusOK {
					t.Fatal("admin key became enrolled key")
				}
				return
			}
			if got := f.call(t); got.Code == http.StatusOK {
				t.Fatal("foreign admission accepted")
			}
			f.counts(t, 1, 0, 1)
		})
	}
}

func TestLocalTrialAdmissionConsumesProofOnlyWithAtomicAudit(t *testing.T) {
	f := newTrialAdmissionFixture(t)
	f.witness(t)
	if _, err := fixtureOwner.Exec(`CREATE FUNCTION fixture_trial_reject_audit() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN
 IF NEW.action='configuration.local-trial.v1' THEN RAISE EXCEPTION 'synthetic trial audit failure'; END IF;RETURN NEW;END$$;
 CREATE TRIGGER fixture_trial_reject_audit BEFORE INSERT ON catalog_audit FOR EACH ROW EXECUTE FUNCTION fixture_trial_reject_audit()`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		fixtureOwner.Exec(`DROP TRIGGER IF EXISTS fixture_trial_reject_audit ON catalog_audit; DROP FUNCTION IF EXISTS fixture_trial_reject_audit()`)
	})
	req := f.controlRequest(t, f.request, f.requestID)
	var body bytes.Buffer
	if _, err := body.ReadFrom(req.Body); err != nil {
		t.Fatal(err)
	}
	run := func() *httptest.ResponseRecorder {
		clone := req.Clone(t.Context())
		clone.Body = io.NopCloser(bytes.NewReader(body.Bytes()))
		w := httptest.NewRecorder()
		f.api.ServeHTTP(&trialDeadlineRecorder{ResponseRecorder: w}, clone)
		return w
	}
	if run().Code != http.StatusServiceUnavailable {
		t.Fatal("required audit failure not opaque")
	}
	f.counts(t, 1, 0, 1)
	proof, err := identity.VerifyProof(req.Header.Get("DPoP"), identity.ProofContext{Method: "POST", URI: f.control.Origin + "/v1/control/action", Token: token, BodyHash: identity.Hash(body.Bytes()), Now: f.now()})
	if err != nil {
		t.Fatal(err)
	}
	var count int
	if err = fixtureOwner.QueryRow(`SELECT count(*) FROM catalog_proofs WHERE actor=$1 AND jkt=$2 AND jti=$3`, f.n.actor.ID, proof.Thumbprint, proof.Claims.Jti).Scan(&count); err != nil || count != 0 {
		t.Fatal("rolled back proof consumed", err)
	}
	if _, err = fixtureOwner.Exec(`DROP TRIGGER fixture_trial_reject_audit ON catalog_audit`); err != nil {
		t.Fatal(err)
	}
	trialAdmissionView(t, run())
	if run().Code == http.StatusOK {
		t.Fatal("exact proof replay accepted")
	}
	f.counts(t, 1, 1, 2)
}

func TestLocalTrialAdmissionPreservesDefaultAndOrdinaryReplayOwnership(t *testing.T) {
	f := newTrialAdmissionFixture(t)
	raw := f.witnessBody(t, f.request, f.requestID)
	if got := f.deviceCall(t, http.MethodPost, trialWitnessPath, raw, f.n.f.phone, true); got.Code != http.StatusNotFound {
		t.Fatal("default witness enabled")
	}
	f.control.LocalTrialAdmission = nil
	var initial int
	if err := fixtureOwner.QueryRow(`SELECT count(*) FROM catalog_proofs`).Scan(&initial); err != nil {
		t.Fatal(err)
	}
	if got := f.call(t); got.Code == http.StatusOK {
		t.Fatal("default Control admission enabled")
	}
	f.counts(t, 0, 0, 0)
	var before int
	if err := fixtureOwner.QueryRow(`SELECT count(*) FROM catalog_proofs`).Scan(&before); err != nil || before != initial {
		t.Fatal("disabled admission wrote a proof", err)
	}
	request := map[string]any{"version": 1, "action": "configuration.inventory.get", "requestId": identity.Hash([]byte("ordinary inventory")), "payload": map[string]string{"id": f.n.target.Device}}
	body, _ := json.Marshal(request)
	r := f.rawControlRequest(t, body)
	w := httptest.NewRecorder()
	f.api.ServeHTTP(w, r)
	var after int
	if err := fixtureOwner.QueryRow(`SELECT count(*) FROM catalog_proofs`).Scan(&after); err != nil || after != before+1 {
		t.Fatal("ordinary replay ownership changed", w.Code, err)
	}
}

func TestLocalTrialAdmissionAmbiguousActionCannotBypassGlobalReplay(t *testing.T) {
	f := newTrialAdmissionFixture(t)
	req := f.controlRequest(t, f.request, f.requestID)
	raw, err := io.ReadAll(req.Body)
	if err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string][]byte{
		"duplicate": append([]byte(`{"action":"configuration.local-trial.v1",`), raw[1:]...),
		"alias":     bytes.Replace(raw, []byte(`"action"`), []byte(`"Action"`), 1),
		"unknown":   append([]byte(`{"unexpected":true,`), raw[1:]...),
		"version":   bytes.Replace(raw, []byte(`"version":1`), []byte(`"version":2`), 1),
	} {
		t.Run(name, func(t *testing.T) {
			var before int
			if err := fixtureOwner.QueryRow(`SELECT count(*) FROM catalog_proofs`).Scan(&before); err != nil {
				t.Fatal(err)
			}
			r := f.rawControlRequest(t, body)
			w := httptest.NewRecorder()
			f.api.ServeHTTP(w, r)
			if w.Code == http.StatusOK {
				t.Fatal("ambiguous action accepted")
			}
			var after int
			if err := fixtureOwner.QueryRow(`SELECT count(*) FROM catalog_proofs`).Scan(&after); err != nil || after != before+1 {
				t.Fatal("global replay bypass", err)
			}
		})
	}
	f.counts(t, 0, 0, 0)
}

func TestLocalTrialAdmissionRejectsRevokedRegrantedAndExpiredAuthority(t *testing.T) {
	for _, name := range []string{"acl", "device", "epoch", "session", "generation", "deadline", "witness_audit_principal", "admission_audit_principal"} {
		t.Run(name, func(t *testing.T) {
			f := newTrialAdmissionFixture(t)
			raw := f.witness(t)
			first := trialAdmissionView(t, f.call(t))
			switch name {
			case "acl":
				tx, err := fixtureOwner.Begin()
				if err != nil {
					t.Fatal(err)
				}
				defer tx.Rollback()
				if _, err = tx.Exec(`DELETE FROM catalog_acl WHERE actor=$1 AND action=$2 AND target_kind='device' AND target_id=$3`, f.n.actor.ID, localtrial.Action, f.n.target.Device); err != nil {
					t.Fatal(err)
				}
				if _, err = tx.Exec(`INSERT INTO catalog_acl(actor,action,target_kind,target_id,expires) VALUES($1,$2,'device',$3,$4)`, f.n.actor.ID, localtrial.Action, f.n.target.Device, f.n.f.now.Add(3*time.Minute).Unix()); err != nil {
					t.Fatal(err)
				}
				if err = tx.Commit(); err != nil {
					t.Fatal(err)
				}
			case "device":
				if _, err := fixtureOwner.Exec(`UPDATE identity_devices SET active=false WHERE id=$1`, f.n.target.Device); err != nil {
					t.Fatal(err)
				}
			case "epoch":
				f.head.Store(8)
			case "session":
				if _, err := fixtureOwner.Exec(`UPDATE identity_sessions SET active=false WHERE device=$1`, f.n.target.Device); err != nil {
					t.Fatal(err)
				}
			case "generation":
				if _, err := fixtureOwner.Exec(`UPDATE identity_sessions SET generation=generation+1 WHERE device=$1`, f.n.target.Device); err != nil {
					t.Fatal(err)
				}
			case "deadline":
				f.offset.Store(time.UnixMilli(first.ExpiresAtMs).Sub(f.now()).Nanoseconds())
			case "witness_audit_principal", "admission_audit_principal":
				// Only the disposable owner can corrupt retained audit evidence;
				// neither runtime role gains audit UPDATE or raw table access.
				action := "configuration.local-trial.witness"
				if name == "admission_audit_principal" {
					action = localtrial.Action
				}
				result, err := fixtureOwner.Exec(`UPDATE catalog_audit SET service_actor='syn443_source_worker' WHERE action=$1`, action)
				if err != nil {
					t.Fatal(err)
				}
				if changed, err := result.RowsAffected(); err != nil || changed != 1 {
					t.Fatal("exact retained audit substitution", err)
				}
				if name == "witness_audit_principal" {
					if got := f.deviceCall(t, http.MethodPost, trialWitnessPath, raw, f.n.f.phone, true); got.Code != http.StatusForbidden {
						t.Fatal("substituted witness audit accepted on exact retry", got.Code)
					}
				}
			}
			if got := f.call(t); got.Code == http.StatusOK {
				t.Fatal("original authority renewed")
			}
			f.counts(t, 1, 1, 2)
		})
	}
}

func TestLocalTrialAdmissionWithholdsLateCommittedReplyAndRetainsFirst(t *testing.T) {
	for _, name := range []string{"epoch", "deadline", "writer"} {
		t.Run(name, func(t *testing.T) {
			f := newTrialAdmissionFixture(t)
			f.witness(t)
			var calls atomic.Int64
			f.control.LocalTrialAdmission.head = func(ctx context.Context) (int64, error) {
				if calls.Add(1) == 3 && name != "writer" {
					if name == "epoch" {
						return 8, nil
					}
					var until int64
					if err := fixtureOwner.QueryRowContext(ctx, `SELECT until_ms FROM managed_local_trial_admissions`).Scan(&until); err != nil {
						return 0, err
					}
					f.offset.Store(time.UnixMilli(until).Sub(f.now()).Nanoseconds())
				}
				return 7, nil
			}
			var deadlineResult any
			var deadlineError error
			if name == "deadline" {
				// Dispatch deliberately captures one entry time plus monotonic
				// elapsed, so changing the outer fixture Clock cannot advance it.
				// Keep real catalog HTTP authentication and restricted SQL, while
				// injecting time through the existing transaction function seam.
				f.api.Configurations = func(ctx context.Context, accessToken, proof string, raw []byte, acceptedAt time.Time) (any, error) {
					if err := ConfigurationRuntimeRole(ctx, f.control.Store.DB, false); err != nil {
						return nil, catalog.ErrDenied
					}
					receipt := invitation.Receipt{Token: accessToken, Proof: proof, URI: f.control.Origin + "/v1/control/action",
						Body: append([]byte(nil), raw...), AcceptedAt: acceptedAt.Unix()}
					defer clear(receipt.Body)
					deadlineResult, deadlineError = f.control.requestLocalTrialAdmission(ctx, receipt, f.now)
					if errors.Is(deadlineError, enrollment.ErrUnavailable) {
						return nil, catalog.ErrUnavailable
					}
					return deadlineResult, deadlineError
				}
			}
			var got *httptest.ResponseRecorder
			if name == "writer" {
				got = httptest.NewRecorder()
				f.api.ServeHTTP(got, f.controlRequest(t, f.request, f.requestID))
			} else {
				got = f.call(t)
			}
			if got.Code != http.StatusServiceUnavailable || bytes.Contains(got.Body.Bytes(), []byte("admissionId")) {
				t.Fatal("late committed result disclosed", got.Code)
			}
			if name == "deadline" && (calls.Load() != 3 || deadlineResult != nil || !errors.Is(deadlineError, enrollment.ErrUnavailable)) {
				t.Fatal("postcommit deadline did not reach the actual transaction fence")
			}
			f.counts(t, 1, 1, 2)
		})
	}
}

func TestLocalTrialWitnessRollsBackRequiredAuditAndExactDPoP(t *testing.T) {
	f := newTrialAdmissionFixture(t)
	if err := f.device.InstallLocalTrialWitness(t.Context(), f.epoch); err != nil {
		t.Fatal(err)
	}
	if _, err := fixtureOwner.Exec(`CREATE FUNCTION fixture_trial_witness_audit() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN
 IF NEW.action='configuration.local-trial.witness' THEN RAISE EXCEPTION 'synthetic witness audit failure'; END IF;RETURN NEW;END$$;
 CREATE TRIGGER fixture_trial_witness_audit BEFORE INSERT ON catalog_audit FOR EACH ROW EXECUTE FUNCTION fixture_trial_witness_audit()`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		fixtureOwner.Exec(`DROP TRIGGER IF EXISTS fixture_trial_witness_audit ON catalog_audit; DROP FUNCTION IF EXISTS fixture_trial_witness_audit()`)
	})
	raw := f.witnessBody(t, f.request, f.requestID)
	r := f.deviceRequest(t, "POST", trialWitnessPath, raw, f.n.f.phone)
	run := func() *httptest.ResponseRecorder {
		clone := r.Clone(t.Context())
		clone.Body = io.NopCloser(bytes.NewReader(raw))
		w := httptest.NewRecorder()
		f.device.ServeHTTP(&trialDeadlineRecorder{ResponseRecorder: w}, clone)
		return w
	}
	if got := run(); got.Code != http.StatusServiceUnavailable {
		t.Fatal("required witness audit", got.Code)
	}
	f.counts(t, 0, 0, 0)
	proof, err := identity.VerifyProof(r.Header.Get("DPoP"), identity.ProofContext{Method: "POST", URI: f.device.Origin + trialWitnessPath, Token: f.session.AccessToken, Nonce: f.session.Nonce, BodyHash: identity.Hash(raw), Now: f.now()})
	if err != nil {
		t.Fatal(err)
	}
	var count int
	if err = fixtureOwner.QueryRow(`SELECT count(*) FROM identity_replays WHERE jkt=$1 AND jti=$2`, proof.Thumbprint, proof.Claims.Jti).Scan(&count); err != nil || count != 0 {
		t.Fatal("device replay survived rollback", err)
	}
	if _, err = fixtureOwner.Exec(`DROP TRIGGER fixture_trial_witness_audit ON catalog_audit`); err != nil {
		t.Fatal(err)
	}
	if got := run(); got.Code != http.StatusOK {
		t.Fatal("same exact unconsumed proof failed", got.Code)
	}
	f.counts(t, 1, 0, 1)
}

func TestLocalTrialWitnessBoundsConcurrentPendingAndCannotRenewExpiredIdentity(t *testing.T) {
	f := newTrialAdmissionFixture(t)
	if err := f.device.InstallLocalTrialWitness(t.Context(), f.epoch); err != nil {
		t.Fatal(err)
	}
	one := f.request
	two := f.request
	two.TrialID = identity.Hash([]byte("second concurrent trial"))
	requests := []*http.Request{f.deviceRequest(t, "POST", trialWitnessPath, f.witnessBody(t, one, f.requestID), f.n.f.phone), f.deviceRequest(t, "POST", trialWitnessPath, f.witnessBody(t, two, f.requestID), f.n.f.phone)}
	done := make(chan *httptest.ResponseRecorder, 2)
	for _, req := range requests {
		go func(r *http.Request) {
			w := httptest.NewRecorder()
			f.device.ServeHTTP(&trialDeadlineRecorder{ResponseRecorder: w}, r)
			done <- w
		}(req)
	}
	successes := 0
	for range 2 {
		select {
		case w := <-done:
			if w.Code == http.StatusOK {
				successes++
			} else if w.Code != http.StatusConflict {
				t.Fatal("unexpected pending failure", w.Code)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("bounded concurrent witness did not finish")
		}
	}
	if successes != 1 {
		t.Fatal("more than one live device slot")
	}
	f.counts(t, 1, 0, 1)
	var expiry int64
	if err := fixtureOwner.QueryRow(`SELECT until_ms FROM managed_local_trial_witnesses`).Scan(&expiry); err != nil {
		t.Fatal(err)
	}
	f.offset.Store(time.UnixMilli(expiry).Add(time.Millisecond).Sub(f.now()).Nanoseconds())
	next := f.request
	next.TrialID = identity.Hash([]byte("new trial after original deadline"))
	if got := f.deviceCall(t, "POST", trialWitnessPath, f.witnessBody(t, next, f.requestID), f.n.f.phone, true); got.Code != http.StatusOK {
		t.Fatal("expired slot not released", got.Code)
	}
	f.counts(t, 2, 0, 2)
}

func TestLocalTrialWitnessWithholdsPostCommitReplyWithoutWriteDeadline(t *testing.T) {
	f := newTrialAdmissionFixture(t)
	if err := f.device.InstallLocalTrialWitness(t.Context(), f.epoch); err != nil {
		t.Fatal(err)
	}
	raw := f.witnessBody(t, f.request, f.requestID)
	if got := f.deviceCall(t, "POST", trialWitnessPath, raw, f.n.f.phone, false); got.Code != http.StatusServiceUnavailable {
		t.Fatal("writer without deadline claimed success", got.Code)
	}
	f.counts(t, 1, 0, 1)
	if got := f.deviceCall(t, "POST", trialWitnessPath, raw, f.n.f.phone, true); got.Code != http.StatusOK {
		t.Fatal("first durable retry lost", got.Code)
	}
	f.counts(t, 1, 0, 1)
}

func TestLocalTrialAdmissionExposesOnlyExactRoleCalls(t *testing.T) {
	f := newTrialAdmissionFixture(t)
	originalRoots := f.device.Roots
	var policyKey *ecdsa.PublicKey
	for _, key := range originalRoots {
		policyKey = key
		break
	}
	for _, tc := range []struct{ name, kid string }{
		{"empty", ""}, {"whitespace", "invalid kid"}, {"path", "../root"},
		{"overlong", strings.Repeat("a", 65)}, {"non_ascii", "root-\u0430"},
	} {
		t.Run("malformed_policy_kid_"+tc.name, func(t *testing.T) {
			f.device.Roots = map[string]*ecdsa.PublicKey{tc.kid: policyKey}
			defer func() { f.device.Roots = originalRoots }()
			if err := f.device.InstallLocalTrialWitness(t.Context(), f.epoch); err == nil {
				t.Fatal("malformed POLICY key ID installed")
			}
		})
	}
	if err := f.device.InstallLocalTrialWitness(t.Context(), f.epoch); err != nil {
		t.Fatal("actual POLICY key ID rejected", err)
	}
	for name, db := range map[string]*sql.DB{"identity": fixtureDevice, "control": fixtureControl, "publisher": fixtureSigner, "source": fixtureSourceWorker} {
		t.Run(name, func(t *testing.T) {
			var calls string
			if err := db.QueryRow(`SELECT COALESCE(string_agg(p.proname,',' ORDER BY p.proname),'') FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
 WHERE n.nspname='public' AND p.proname LIKE 'managed_local_trial_%' AND p.proname NOT LIKE 'managed_local_trial_config_%' AND has_function_privilege(current_user,p.oid,'EXECUTE')`).Scan(&calls); err != nil {
				t.Fatal(err)
			}
			want := map[string]string{
				"identity":  "managed_local_trial_bootstrap_read,managed_local_trial_bootstrap_witness,managed_local_trial_witness_fence,managed_local_trial_witness_record",
				"control":   "managed_local_trial_admission_fence,managed_local_trial_admission_record,managed_local_trial_admission_record_custodied",
				"publisher": "managed_local_trial_admission_metadata,managed_local_trial_admission_proof,managed_local_trial_clock_first",
				"source":    "",
			}[name]
			if calls != want {
				t.Fatal("unexpected runtime function set")
			}
			for _, table := range []string{"managed_local_trial_witnesses", "managed_local_trial_admissions", "managed_local_trial_admission_proofs", "managed_local_trial_clocks", "managed_local_trial_expected_bootstraps", "managed_local_trial_bootstrap_witnesses"} {
				if _, err := db.Exec("SELECT * FROM " + table); err == nil {
					t.Fatal("raw table read")
				}
			}
		})
	}
	if _, err := NewLocalTrialAdmissionControl(t.Context(), fixtureOwner, f.epoch, f.device.Roots); err == nil {
		t.Fatal("owner runtime accepted")
	}
	if _, err := NewLocalTrialAdmissionControl(t.Context(), fixtureControl, nil, f.device.Roots); err == nil {
		t.Fatal("missing head accepted")
	}
}
