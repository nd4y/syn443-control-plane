//go:build postgres

package deviceprovisioning

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/catalog"
	"github.com/nd4y/syn443-control-plane/internal/identity"
)

func TestDiagnosticResultReadRequiresFreshExactAuthorityAndRetainedBinding(t *testing.T) {
	n, control, _, _ := layerPublisherFixture(t)
	api, err := catalog.NewAPI(n.api, n.f.v, control.Origin, control.AssuranceACR, false)
	if err != nil {
		t.Fatal(err)
	}
	api.Clock = func() time.Time { return n.f.now }
	api.Configurations = control.ControlAction
	device, sibling := n.target.Device, "synthetic-counter-sibling"
	seedConfigurationDevice(t, storedLayersFixture{n: n}, sibling, true)
	window := identity.Hash([]byte("synthetic retained counters window"))
	digest := identity.Hash([]byte("synthetic counter body"))
	requested := n.f.now.Add(-2 * time.Minute).UnixMilli()
	expires := requested + 60_000
	received := expires - 1000
	binding := identity.Hash([]byte(n.target.Thumbprint + "\x00" + n.target.GrantHash))
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := fixtureOwner.Exec(query, args...); err != nil {
			t.Fatal("cannot seed closed counter fixture", err)
		}
	}
	exec(`INSERT INTO managed_diagnostic_windows(id,device,binding_hash,requested_by,ttl_seconds,requested_at_ms,expires_at_ms)
	  VALUES($1,$2,$3,$4,60,$5,$6)`, window, device, binding, n.actor.ID, requested, expires)
	// The separate write-path suite verifies the actual signatures and
	// fenced acceptance. These placeholders never enter an API response.
	exec(`INSERT INTO managed_diagnostic_window_approvals(window_id,approval) VALUES($1,$2)`, window, strings.Repeat("a", 128))
	exec(`INSERT INTO managed_diagnostic_window_permits(window_id,expires_at_ms,signed_permit) VALUES($1,$2,$3)`,
		window, expires, strings.Repeat("p", 128))
	exec(`INSERT INTO managed_diagnostic_window_results(window_id,body_hash,counters,received_at_ms)
	  VALUES($1,$2,ARRAY[1,0,0,0,0,0,3],$3)`, window, digest, received)
	call := func(name, id, windowID string, want int) []byte {
		t.Helper()
		raw, token, proof := configurationCall(t, n, control, diagnosticWindowResultRead, identity.Hash([]byte(name)),
			map[string]string{"id": id, "windowId": windowID})
		req := httptest.NewRequest(http.MethodPost, control.Origin+"/v1/control/action", bytes.NewReader(raw))
		req.RemoteAddr = "127.0.0.1:8000"
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "DPoP "+token)
		req.Header.Set("DPoP", proof)
		w := httptest.NewRecorder()
		api.ServeHTTP(w, req)
		if w.Code != want {
			t.Fatalf("%s returned HTTP %d, wanted %d", name, w.Code, want)
		}
		return w.Body.Bytes()
	}
	hour := n.f.now.Add(time.Hour)
	requireWindowGrant(t, n, diagnosticWindowGet, device, hour)
	call("metadata has no result authority", device, window, http.StatusForbidden)
	requireWindowGrant(t, n, diagnosticWindowResultRead, device, hour)
	requireWindowGrant(t, n, diagnosticWindowResultRead, sibling, hour)
	acr, methods := n.f.v.p.ACR, n.f.v.p.Methods
	n.f.v.p.ACR, n.f.v.p.Methods = "", nil
	challenge := []byte("catalog_reauthentication_required")
	if !bytes.Contains(call("known result window needs MFA", device, window, http.StatusForbidden), challenge) {
		t.Fatal("known exact window did not offer MFA")
	}
	if bytes.Contains(call("sibling must not offer MFA", sibling, window, http.StatusForbidden), challenge) {
		t.Fatal("window availability leaked across exact devices")
	}
	n.f.v.p.ACR, n.f.v.p.Methods = acr, methods
	call("sibling cannot read", sibling, window, http.StatusForbidden)
	call("unknown window cannot read", device, identity.Hash([]byte("different window")), http.StatusForbidden)
	raw := call("retained result", device, window, http.StatusOK)
	var result DiagnosticCounterResult
	if identity.Decode(raw, &result, true) != nil || result != (DiagnosticCounterResult{
		Device: device, WindowID: window, ReceivedAtMs: received, Counters: diagnosticResultCounters{Lifecycle: 1, EngineFailure: 3},
	}) || bytes.Contains(raw, []byte(digest)) {
		t.Fatal("unexpected scoped result")
	}
	unrelatedKey := identity.Hash([]byte("unrelated device key"))
	oldBinding := identity.Hash([]byte(unrelatedKey + "\x00" + n.target.GrantHash))
	exec(`UPDATE managed_diagnostic_windows SET binding_hash=$2 WHERE id=$1`, window, oldBinding)
	call("different window key cannot read", device, window, http.StatusForbidden)
	var projected int
	if err := fixtureControl.QueryRow(`SELECT count(*) FROM public.diagnostic_window_support_result($1,$2,$3,$4)`,
		n.f.now.UnixMilli(), n.actor.ID, device, window).Scan(&projected); err != nil || projected != 0 {
		t.Fatal("SQL projection accepted an outdated binding", err)
	}
	exec(`UPDATE managed_diagnostic_windows SET binding_hash=$2 WHERE id=$1`, window, binding)
	exec(`UPDATE identity_accounts SET grant_hash=$2 WHERE owner=$1`, n.target.Owner, identity.Hash([]byte("rotated device grant")))
	call("rotated grant cannot read", device, window, http.StatusForbidden)
	exec(`UPDATE identity_accounts SET grant_hash=$2 WHERE owner=$1`, n.target.Owner, n.target.GrantHash)
	exec(`UPDATE managed_diagnostic_window_results SET received_at_ms=$2 WHERE window_id=$1`,
		window, n.f.now.Add(-24*time.Hour).UnixMilli())
	unavailable := call("retention fences unswept row", device, window, http.StatusNotFound)
	if !bytes.Contains(unavailable, []byte("diagnostic_result_unavailable")) {
		t.Fatal("eligible operator did not receive a scoped unavailable response")
	}
	exec(`UPDATE managed_diagnostic_window_results SET received_at_ms=$2 WHERE window_id=$1`, window, received)
	exec(`UPDATE managed_diagnostic_windows SET canceled_at_ms=$2,cancel_request=$3 WHERE id=$1`,
		window, received, identity.Hash([]byte("synthetic cancellation")))
	if raw := call("canceled result cannot read", device, window, http.StatusNotFound); !bytes.Equal(raw, unavailable) {
		t.Fatal("unavailable response exposed cancellation")
	}
	exec(`UPDATE managed_diagnostic_windows SET canceled_at_ms=NULL,cancel_request=NULL WHERE id=$1`, window)
	exec(`DELETE FROM managed_diagnostic_window_results WHERE window_id=$1`, window)
	if raw := call("result not submitted", device, window, http.StatusNotFound); !bytes.Equal(raw, unavailable) {
		t.Fatal("unavailable response exposed submission state")
	}

	var audit int
	if err := fixtureOwner.QueryRow(`SELECT count(*) FROM catalog_audit WHERE actor=$1 AND action=$2 AND target=$3
	  AND before_hash='' AND after_hash='' AND outcome='read'`, n.actor.ID, diagnosticWindowResultRead, device).
		Scan(&audit); err != nil || audit != 1 {
		t.Fatal("only the successful result read should have an audit row", err)
	}
	var grantLeak bool
	if err := fixtureOwner.QueryRow(`SELECT has_table_privilege('syn443_control_api','managed_diagnostic_window_results','SELECT')
	   OR has_function_privilege('syn443_identity_api','public.diagnostic_window_support_result(bigint,text,text,text)','EXECUTE')
	   OR has_function_privilege('syn443_identity_publisher','public.diagnostic_window_support_result(bigint,text,text,text)','EXECUTE')`).
		Scan(&grantLeak); err != nil || grantLeak {
		t.Fatal("result rows became readable outside the scoped support action", err)
	}
}
