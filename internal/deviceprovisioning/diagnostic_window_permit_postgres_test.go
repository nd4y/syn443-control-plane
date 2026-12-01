//go:build postgres

package deviceprovisioning

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/catalog"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
	"github.com/nd4y/syn443-control-plane/internal/policy"
)

func TestDiagnosticPermitOnlyReachesTheAuthenticatedOptedInDevice(t *testing.T) {
	ctx := context.Background()
	n, control, _, configWorker := layerPublisherFixture(t)
	device := n.target.Device
	configKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	configWorker.Key, configWorker.KeyID = configKey, "synthetic-configuration-key"
	configWorker.Roots = map[string]*ecdsa.PublicKey{configWorker.KeyID: &configKey.PublicKey}
	issuer := enrollment.DiagnosticPermitPublisher{Store: n.publisher.Store, ConfigRoots: configWorker.Roots,
		KeyID: n.publisher.KeyID, Key: n.publisher.Key}
	grantUntil := n.f.now.Add(time.Hour)
	requireWindowGrant(t, n, diagnosticWindowCreate, device, grantUntil)
	requireWindowGrant(t, n, diagnosticWindowCancel, device, grantUntil)
	admin := func(action, name string, payload any) DiagnosticWindow {
		t.Helper()
		raw, token, proof := configurationCall(t, n, control, action, identity.Hash([]byte(name)), payload)
		replied, err := control.Dispatch(ctx, token, proof, raw, n.f.now)
		if err != nil {
			t.Fatal(err)
		}
		return replied.(DiagnosticWindow)
	}
	window := admin(diagnosticWindowCreate, "new diagnostic request", map[string]any{"id": device, "ttlSeconds": 60})
	body, status := n.f.deviceCall(t, n.deviceStore, "/v1/invitations/complete", n.claim,
		identity.Hash([]byte("synthetic diagnostic device session")))
	var completed invitation.Completion
	if status != http.StatusOK || json.Unmarshal(body, &completed) != nil || completed.Session.DeviceID != device {
		t.Fatal("approved handset fixture missing", status)
	}
	session := completed.Session
	api := n.f.invitationAPI(t, n.deviceStore)
	counterBody := func(id string) string {
		return `{"windowId":"` + id + `","counters":{"lifecycle":1,"recovery":2,"network":3,"dns":4,"transport":5,"engine":6,"engine_failure":7}}`
	}
	counterRequest := func(key *ecdsa.PrivateKey, payload, proofBody string) *http.Request {
		t.Helper()
		target := api.Origin + "/v1/device/diagnostic-window/counters"
		req := httptest.NewRequest(http.MethodPost, target, strings.NewReader(payload))
		req.RemoteAddr = "127.0.0.1:14252"
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "DPoP "+session.AccessToken)
		req.Header.Set("DPoP", signedMethod(t, key, http.MethodPost, target, session.AccessToken, session.Nonce, []byte(proofBody), n.f.now))
		return req
	}
	serve := func(req *http.Request) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		api.ServeHTTP(rec, req)
		return rec
	}
	postCounters := func(key *ecdsa.PrivateKey, payload, proofBody string) *httptest.ResponseRecorder {
		return serve(counterRequest(key, payload, proofBody))
	}
	counters := counterBody(window.WindowID)
	if r := postCounters(n.f.phone, counters, counters); r.Code != http.StatusForbidden {
		t.Fatal("unsigned diagnostic result was accepted", r.Code)
	}
	pull := func(key *ecdsa.PrivateKey, optin ...string) *httptest.ResponseRecorder {
		t.Helper()
		target := api.Origin + "/v1/device/policy"
		req := httptest.NewRequest(http.MethodGet, target, nil)
		req.RemoteAddr = "127.0.0.1:14252"
		req.Header.Set("Authorization", "DPoP "+session.AccessToken)
		req.Header.Set("DPoP", signedMethod(t, key, http.MethodGet, target, session.AccessToken, session.Nonce, nil, n.f.now))
		for _, value := range optin {
			req.Header.Add(policy.DiagnosticWindowAcceptHeader, value)
		}
		rec := httptest.NewRecorder()
		api.ServeHTTP(rec, req)
		return rec
	}
	baseline := pull(n.f.phone, "1")
	if baseline.Code != 200 || baseline.Header().Get(policy.DiagnosticWindowHeader) != "" || baseline.Header().Get("ETag") == "" {
		t.Fatal("unsigned request was visible to the handset", baseline.Code)
	}
	assertOriginal := func(response *httptest.ResponseRecorder, wanted string) {
		t.Helper()
		if response.Code != 200 || !bytes.Equal(response.Body.Bytes(), baseline.Body.Bytes()) ||
			response.Header().Get("ETag") != baseline.Header().Get("ETag") ||
			response.Header().Get(policy.DiagnosticWindowHeader) != wanted {
			t.Fatal("policy body, ETag or scoped sidecar changed unexpectedly", response.Code)
		}
	}
	n.f.now = n.f.now.Add(2 * time.Second)
	if err = configWorker.RunDiagnosticApprovalOnce(ctx, n.f.now); err != nil {
		t.Fatal(err)
	}
	n.f.now = n.f.now.Add(time.Second)
	badRoots := issuer
	badRoots.ConfigRoots = map[string]*ecdsa.PublicKey{configWorker.KeyID: &n.publisher.Key.PublicKey}
	if err = badRoots.RunOnce(ctx, n.f.now); err != nil {
		t.Fatal(err)
	}
	assertOriginal(pull(n.f.phone, "1"), "")
	if err = issuer.RunOnce(ctx, n.f.now); err != nil {
		t.Fatal(err)
	}
	n.f.now = n.f.now.Add(time.Second)
	authorized := pull(n.f.phone, "1")
	header := authorized.Header().Get(policy.DiagnosticWindowHeader)
	if header == "" {
		t.Fatal("approved policy-key sidecar missing", authorized.Code)
	}
	assertOriginal(authorized, header)
	assigned, err := policy.VerifyBound(authorized.Body.String(), api.Roots, device, n.target.Thumbprint, n.f.now)
	if err != nil {
		t.Fatal("unchanged ordinary policy is invalid", err)
	}
	permit, err := policy.VerifyDiagnosticPermit(header, authorized.Body.String(), assigned, api.Roots, n.f.now.Add(time.Second))
	if err != nil || permit.WindowID != window.WindowID || permit.TargetDevice != device ||
		permit.ExpiresAtMs != window.ExpiresAtMs || permit.PolicyContentHash != assigned.ContentHash {
		t.Fatal("delivered diagnostic permit has the wrong scope", err)
	}
	assertOriginal(pull(n.f.phone), "")
	assertOriginal(pull(n.f.phone, "1", "1"), "")
	if unauthorized := pull(configKey, "1"); unauthorized.Code < 400 || unauthorized.Header().Get(policy.DiagnosticWindowHeader) != "" {
		t.Fatal("a different device key received a permit")
	}
	if r := postCounters(configKey, counters, counters); r.Code != http.StatusForbidden {
		t.Fatal("a different device key could submit a result", r.Code)
	}
	missing := counterBody(identity.Hash([]byte("synthetic sibling window")))
	if r := postCounters(n.f.phone, missing, missing); r.Code != http.StatusForbidden {
		t.Fatal("an unrelated window could receive a result", r.Code)
	}
	changed := strings.Replace(counters, `"dns":4`, `"dns":5`, 1)
	if r := postCounters(n.f.phone, changed, counters); r.Code != http.StatusUnauthorized {
		t.Fatal("a changed raw body kept a valid DPoP proof", r.Code)
	}
	if _, err = fixtureOwner.Exec(`UPDATE managed_diagnostic_window_permits SET signed_permit=$2 WHERE window_id=$1`, window.WindowID, strings.Repeat("x", 128)); err != nil {
		t.Fatal(err)
	}
	if r := postCounters(n.f.phone, counters, counters); r.Code != http.StatusForbidden {
		t.Fatal("invalid stored permit signature authorized a result", r.Code)
	}
	if _, err = fixtureOwner.Exec(`UPDATE managed_diagnostic_window_permits SET signed_permit=$2 WHERE window_id=$1`, window.WindowID, header); err != nil {
		t.Fatal(err)
	}
	if _, err = fixtureOwner.Exec(`UPDATE identity_sessions SET access_until=$2 WHERE device=$1`, device, n.f.now.Unix()); err != nil {
		t.Fatal(err)
	}
	if r := postCounters(n.f.phone, counters, counters); r.Code != http.StatusForbidden {
		t.Fatal("expired device session authorized a result", r.Code)
	}
	if _, err = fixtureOwner.Exec(`UPDATE identity_sessions SET access_until=$2 WHERE device=$1`, device, session.AccessUntilMs/1000); err != nil {
		t.Fatal(err)
	}
	if _, err = fixtureOwner.Exec(`UPDATE catalog_acl SET expires=$4 WHERE actor=$1 AND action=$2 AND target_id=$3`,
		n.actor.ID, diagnosticWindowCreate, device, n.f.now.Unix()); err != nil {
		t.Fatal(err)
	}
	if r := postCounters(n.f.phone, counters, counters); r.Code != http.StatusForbidden {
		t.Fatal("expired creator grant authorized a result", r.Code)
	}
	if _, err = fixtureOwner.Exec(`UPDATE catalog_acl SET expires=$4 WHERE actor=$1 AND action=$2 AND target_id=$3`,
		n.actor.ID, diagnosticWindowCreate, device, grantUntil.Unix()); err != nil {
		t.Fatal(err)
	}
	accepted := make(chan *httptest.ResponseRecorder, 2)
	for range 2 {
		req := counterRequest(n.f.phone, counters, counters)
		go func() { accepted <- serve(req) }()
	}
	for range 2 {
		r := <-accepted
		var receipt map[string]string
		if r.Code != http.StatusOK || json.Unmarshal(r.Body.Bytes(), &receipt) != nil || len(receipt) != 2 ||
			receipt["windowId"] != window.WindowID || receipt["bodyHash"] != identity.Hash([]byte(counters)) {
			t.Fatal("same request did not receive the exact bound receipt", r.Code)
		}
	}
	if r := postCounters(n.f.phone, changed, changed); r.Code != http.StatusConflict {
		t.Fatal("a changed result replaced the first accepted body", r.Code)
	}
	var received int64
	if err = fixtureOwner.QueryRow(`SELECT received_at_ms FROM managed_diagnostic_window_results WHERE window_id=$1 AND counters=ARRAY[1,2,3,4,5,6,7]`, window.WindowID).Scan(&received); err != nil {
		t.Fatal("stored closed counters missing", err)
	}
	supportAPI, err := catalog.NewAPI(n.api, n.f.v, control.Origin, control.AssuranceACR, false)
	if err != nil {
		t.Fatal(err)
	}
	supportAPI.Clock = func() time.Time { return n.f.now }
	supportAPI.Configurations = control.ControlAction
	readResult := func(t *testing.T, name string, want int) []byte {
		t.Helper()
		raw, token, proof := configurationCall(t, n, control, diagnosticWindowResultRead, identity.Hash([]byte(name)),
			map[string]string{"id": device, "windowId": window.WindowID})
		req := httptest.NewRequest(http.MethodPost, control.Origin+"/v1/control/action", bytes.NewReader(raw))
		req.RemoteAddr = "127.0.0.1:8000"
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "DPoP "+token)
		req.Header.Set("DPoP", proof)
		rec := httptest.NewRecorder()
		supportAPI.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Fatalf("diagnostic read returned HTTP %d, wanted %d", rec.Code, want)
		}
		return rec.Body.Bytes()
	}
	assertReadAudit := func(t *testing.T, want int) {
		t.Helper()
		var audits int
		if err := fixtureOwner.QueryRow(`SELECT count(*) FROM catalog_audit WHERE actor=$1 AND action=$2 AND target=$3
		  AND before_hash='' AND after_hash='' AND outcome='read'`, n.actor.ID, diagnosticWindowResultRead, device).
			Scan(&audits); err != nil || audits != want {
			t.Fatal("successful diagnostic reads do not match the scoped audit", err)
		}
	}
	t.Run("accepted_counters_require_separate_read_authority_and_preserve_audit", func(t *testing.T) {
		requireWindowGrant(t, n, diagnosticWindowGet, device, grantUntil)
		readResult(t, "accepted counters without read authority", http.StatusForbidden)
		assertReadAudit(t, 0)
		requireWindowGrant(t, n, diagnosticWindowResultRead, device, grantUntil)
		raw := readResult(t, "accepted counters with read authority", http.StatusOK)
		var uploaded struct {
			WindowID string                   `json:"windowId"`
			Counters diagnosticResultCounters `json:"counters"`
		}
		var result DiagnosticCounterResult
		if identity.Decode([]byte(counters), &uploaded, true) != nil || identity.Decode(raw, &result, true) != nil ||
			result != (DiagnosticCounterResult{Device: device, WindowID: uploaded.WindowID, ReceivedAtMs: received, Counters: uploaded.Counters}) {
			t.Fatal("operator did not receive the exact accepted diagnostic result")
		}
		var fields map[string]json.RawMessage
		var counterFields map[string]int
		if json.Unmarshal(raw, &fields) != nil || len(fields) != 4 ||
			json.Unmarshal(fields["counters"], &counterFields) != nil || len(counterFields) != 7 ||
			bytes.Contains(raw, []byte(identity.Hash([]byte(counters)))) {
			t.Fatal("diagnostic result omitted closed fields or disclosed receipt metadata")
		}
		assertReadAudit(t, 1)
	})
	if _, err = fixtureDevice.Exec(`SELECT counters FROM managed_diagnostic_window_results`); err == nil {
		t.Fatal("identity API can read counters directly")
	}
	if _, err = fixtureControl.Exec(`SELECT counters FROM managed_diagnostic_window_results`); err == nil {
		t.Fatal("control API can read counters directly")
	}
	var expired int
	if err = fixtureDevice.QueryRow(`SELECT count(*) FROM public.diagnostic_window_result_authority($1,$2,$3,$4)`,
		permit.ExpiresAtMs, window.WindowID, device, identity.Hash([]byte(n.target.Thumbprint+"\x00"+n.target.GrantHash))).Scan(&expired); err != nil || expired != 0 {
		t.Fatal("expired permit remains available for result writes", err)
	}
	n.f.now = n.f.now.Add(time.Second)
	if err = issuer.RunOnce(ctx, n.f.now); err != nil {
		t.Fatal(err)
	}
	assertOriginal(pull(n.f.phone, "1"), header)
	var raw string
	if err = fixtureControl.QueryRow(`SELECT COALESCE(public.diagnostic_window_device_permit($1,$2,$3),'')`,
		n.f.now.UnixMilli(), device, identity.Hash([]byte(n.target.Thumbprint+"\x00"+n.target.GrantHash))).Scan(&raw); err == nil {
		t.Fatal("control API role gained a permit-delivery privilege")
	}
	var siblingPermit string
	if err = fixtureDevice.QueryRow(`SELECT COALESCE(public.diagnostic_window_device_permit($1,$2,$3),'')`,
		n.f.now.UnixMilli(), "synthetic-sibling", identity.Hash([]byte(n.target.Thumbprint+"\x00"+n.target.GrantHash))).Scan(&siblingPermit); err != nil || siblingPermit != "" {
		t.Fatal("permit query leaked data across device bindings", err)
	}
	if _, err = fixtureOwner.Exec(`REVOKE EXECUTE ON FUNCTION diagnostic_window_device_permit(bigint,text,text) FROM syn443_identity_api`); err != nil {
		t.Fatal(err)
	}
	restoreRole := func() {
		t.Helper()
		if _, err := fixtureOwner.Exec(`GRANT EXECUTE ON FUNCTION diagnostic_window_device_permit(bigint,text,text) TO syn443_identity_api`); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(restoreRole)
	assertOriginal(pull(n.f.phone, "1"), "")
	restoreRole()
	admin(diagnosticWindowCancel, "cancel issued diagnostic request", map[string]any{"id": device, "windowId": window.WindowID})
	assertOriginal(pull(n.f.phone, "1"), "")
	if r := postCounters(n.f.phone, counters, counters); r.Code != http.StatusForbidden {
		t.Fatal("canceled diagnostic window still accepted a retry", r.Code)
	}
	t.Run("canceled_window_hides_retained_counters", func(t *testing.T) {
		var retained int
		if err := fixtureOwner.QueryRow(`SELECT count(*) FROM managed_diagnostic_window_results
		  WHERE window_id=$1 AND received_at_ms=$2 AND body_hash=$3`, window.WindowID, received, identity.Hash([]byte(counters))).
			Scan(&retained); err != nil || retained != 1 {
			t.Fatal("accepted diagnostic result was replaced or removed before retention", err)
		}
		raw := readResult(t, "canceled accepted counters", http.StatusNotFound)
		var unavailable map[string]string
		if identity.Decode(raw, &unavailable, true) != nil || len(unavailable) != 1 || unavailable["code"] != "diagnostic_result_unavailable" {
			t.Fatal("canceled diagnostic result exposed private availability")
		}
		assertReadAudit(t, 1)
	})
	next := admin(diagnosticWindowCreate, "superseding diagnostic request", map[string]any{"id": device, "ttlSeconds": 60})
	n.f.now = n.f.now.Add(2 * time.Second)
	if err = configWorker.RunDiagnosticApprovalOnce(ctx, n.f.now); err != nil {
		t.Fatal(err)
	}
	if _, err = fixtureOwner.Exec(`DELETE FROM catalog_acl WHERE actor=$1 AND action=$2 AND target_id=$3`,
		n.actor.ID, diagnosticWindowCreate, device); err != nil {
		t.Fatal(err)
	}
	if err = issuer.RunOnce(ctx, n.f.now); err != nil {
		t.Fatal(err)
	}
	var issued int
	if err = fixtureOwner.QueryRow(`SELECT count(*) FROM managed_diagnostic_window_permits WHERE window_id=$1`, next.WindowID).Scan(&issued); err != nil || issued != 0 {
		t.Fatal("revoked creator ACL produced a signed permit", err)
	}
	assertOriginal(pull(n.f.phone, "1"), "")
	for _, check := range []struct {
		delta time.Duration
		want  int
	}{{24*time.Hour - time.Second, 1}, {24 * time.Hour, 0}} {
		if _, err = n.publisher.Store.Now(ctx, time.UnixMilli(received).Add(check.delta)); err != nil {
			t.Fatal(err)
		}
		if err = n.publisher.Store.PruneDiagnosticResults(ctx); err != nil {
			t.Fatal(err)
		}
		var rows int
		if err = fixtureOwner.QueryRow(`SELECT count(*) FROM managed_diagnostic_window_results WHERE window_id=$1`, window.WindowID).Scan(&rows); err != nil || rows != check.want {
			t.Fatal("diagnostic result cleanup crossed the retention cutoff", rows, err)
		}
	}
}
