//go:build postgres

package deviceprovisioning

import (
	"bytes"
	"context"
	"errors"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/catalog"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
)

func requireWindowGrant(t *testing.T, n networkFixture, action, device string, until time.Time) {
	t.Helper()
	if _, err := fixtureOwner.Exec(`INSERT INTO catalog_acl(actor,action,target_kind,target_id,expires)
	  VALUES($1,$2,'device',$3,$4)`, n.actor.ID, action, device, until.Unix()); err != nil {
		t.Fatal(err)
	}
}

func TestDiagnosticWindowHTTPRequiresExactDeviceActionAndFreshAssurance(t *testing.T) {
	n, c, _, _ := layerPublisherFixture(t)
	api, err := catalog.NewAPI(n.api, n.f.v, c.Origin, c.AssuranceACR, false)
	if err != nil {
		t.Fatal(err)
	}
	api.Clock = func() time.Time { return n.f.now }
	api.Configurations = c.ControlAction
	call := func(action, operation string, payload any, want int) []byte {
		t.Helper()
		raw, controlToken, proof := configurationCall(t, n, c, action, identity.Hash([]byte(operation)), payload)
		req := httptest.NewRequest("POST", c.Origin+"/v1/control/action", bytes.NewReader(raw))
		req.RemoteAddr = "127.0.0.1:8000"
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "DPoP "+controlToken)
		req.Header.Set("DPoP", proof)
		w := httptest.NewRecorder()
		api.ServeHTTP(w, req)
		if w.Code != want {
			t.Fatalf("%s: HTTP %d instead of %d: %s", action, w.Code, want, w.Body.String())
		}
		return w.Body.Bytes()
	}
	decode := func(raw []byte) DiagnosticWindow {
		t.Helper()
		var result DiagnosticWindow
		if err := identity.DecodeConfiguration(raw, &result); err != nil || result.Device != n.target.Device {
			t.Fatal("unexpected diagnostic window response", err)
		}
		return result
	}
	device := n.target.Device
	sibling := "synthetic-window-sibling"
	seedConfigurationDevice(t, storedLayersFixture{n: n}, sibling, true)
	grantUntil := n.f.now.Add(time.Hour)
	create := map[string]any{"id": device, "ttlSeconds": 60}
	read := map[string]any{"id": device}
	call(diagnosticWindowCreate, "wildcard must not create", create, 403)
	requireWindowGrant(t, n, diagnosticWindowCreate, device, grantUntil)
	call(diagnosticWindowCreate, "foreign sibling", map[string]any{"id": sibling, "ttlSeconds": 60}, 403)
	call(diagnosticWindowCreate, "oversize TTL", map[string]any{"id": device, "ttlSeconds": 901}, 400)
	call(diagnosticWindowCreate, "forged destination", map[string]any{"id": device, "ttlSeconds": 60, "target": "example.invalid"}, 400)
	call(diagnosticWindowGet, "create does not grant read", read, 403)
	requireWindowGrant(t, n, diagnosticWindowGet, device, grantUntil)
	if view := decode(call(diagnosticWindowGet, "empty diagnostic window", read, 200)); view.State != "none" || view.WindowID != "" {
		t.Fatal("empty device did not return none")
	}

	acr, methods := n.f.v.p.ACR, n.f.v.p.Methods
	n.f.v.p.ACR, n.f.v.p.Methods = "", nil
	if raw := call(diagnosticWindowCreate, "MFA required for known device", create, 403); !bytes.Contains(raw, []byte("catalog_reauthentication_required")) {
		t.Fatal("scoped admin did not receive an assurance challenge")
	}
	if raw := call(diagnosticWindowGet, "foreign device must not offer MFA", map[string]any{"id": sibling}, 403); bytes.Contains(raw, []byte("catalog_reauthentication_required")) {
		t.Fatal("foreign device disclosed its availability")
	}
	n.f.v.p.ACR, n.f.v.p.Methods = acr, methods

	created := decode(call(diagnosticWindowCreate, "valid diagnostic window", create, 200))
	if created.State != "requested" || len(created.WindowID) != 43 || created.ExpiresAtMs-created.RequestedAtMs != 60_000 {
		t.Fatal("invalid requested window")
	}
	if retried := decode(call(diagnosticWindowCreate, "valid diagnostic window", create, 200)); retried != created {
		t.Fatal("lost reply retry extended the window")
	}
	call(diagnosticWindowCreate, "valid diagnostic window", map[string]any{"id": device, "ttlSeconds": 61}, 409)
	call(diagnosticWindowCreate, "distinct request while live", create, 409)
	cancel := map[string]any{"id": device, "windowId": created.WindowID}
	call(diagnosticWindowCancel, "read does not grant cancellation", cancel, 403)
	requireWindowGrant(t, n, diagnosticWindowCancel, device, grantUntil)
	requireWindowGrant(t, n, diagnosticWindowCancel, sibling, grantUntil)
	call(diagnosticWindowCancel, "cannot cancel window by selected sibling", map[string]any{"id": sibling, "windowId": created.WindowID}, 403)
	cancelled := decode(call(diagnosticWindowCancel, "cancel request", cancel, 200))
	if cancelled.State != "canceled" || decode(call(diagnosticWindowCancel, "cancel request", cancel, 200)) != cancelled {
		t.Fatal("cancel failed or was not idempotent")
	}
	replacement := decode(call(diagnosticWindowCreate, "successor", create, 200))
	if replacement.WindowID == created.WindowID || replacement.State != "requested" {
		t.Fatal("cancel did not allow independent successor")
	}
	call(diagnosticWindowCancel, "cancel request", map[string]any{"id": device, "windowId": replacement.WindowID}, 409)
	n.f.now = n.f.now.Add(61 * time.Second)
	if view := decode(call(diagnosticWindowGet, "elapsed diagnostic window", read, 200)); view.State != "expired" || view.WindowID != replacement.WindowID {
		t.Fatal("expired window reported live")
	}
	if _, err = fixtureOwner.Exec(`UPDATE identity_accounts SET grant_hash=$2 WHERE owner=$1`, n.target.Owner, identity.Hash([]byte("rotated synthetic grant"))); err != nil {
		t.Fatal(err)
	}
	if view := decode(call(diagnosticWindowGet, "rotated binding", read, 200)); view.State != "none" {
		t.Fatal("a replaced binding inherited the old window")
	}
	if _, err = fixtureOwner.Exec(`DELETE FROM catalog_acl WHERE actor=$1 AND action=$2 AND target_id=$3`, n.actor.ID, diagnosticWindowGet, device); err != nil {
		t.Fatal(err)
	}
	call(diagnosticWindowGet, "read authority revoked", read, 403)

	var createdAudit, canceledAudit, windows int
	if err = fixtureOwner.QueryRow(`SELECT
	  (SELECT count(*) FROM catalog_audit WHERE target=$1 AND action=$2),
	  (SELECT count(*) FROM catalog_audit WHERE target=$1 AND action=$3),
	  (SELECT count(*) FROM managed_diagnostic_windows WHERE device=$1)`, device, diagnosticWindowCreate, diagnosticWindowCancel).
		Scan(&createdAudit, &canceledAudit, &windows); err != nil || createdAudit != 2 || canceledAudit != 1 || windows != 2 {
		t.Fatal("incorrect committed request or duplicate audit", createdAudit, canceledAudit, windows, err)
	}
	for _, role := range []string{"syn443_identity_api", "syn443_identity_publisher", "syn443_source_worker"} {
		var canRead bool
		if err = fixtureOwner.QueryRow(`SELECT has_any_column_privilege($1::text,'managed_diagnostic_windows','SELECT,INSERT,UPDATE')
		  OR has_table_privilege($1::text,'managed_diagnostic_windows','DELETE')`, role).Scan(&canRead); err != nil || canRead {
			t.Fatal("unrelated role received window authority", role, err)
		}
	}
}

func TestDiagnosticWindowOrderSurvivesClockReversalAndReplay(t *testing.T) {
	n, c, _, _ := layerPublisherFixture(t)
	device, baseline := n.target.Device, n.f.now
	for _, action := range []string{diagnosticWindowCreate, diagnosticWindowGet, diagnosticWindowCancel} {
		requireWindowGrant(t, n, action, device, baseline.Add(time.Hour))
	}
	call := func(action, request string, payload any) DiagnosticWindow {
		t.Helper()
		raw, token, proof := configurationCall(t, n, c, action, identity.Hash([]byte(request)), payload)
		value, err := c.Dispatch(context.Background(), token, proof, raw, n.f.now)
		got, ok := value.(DiagnosticWindow)
		if err != nil || !ok || got.Device != device {
			t.Fatal("diagnostic window action", action, err)
		}
		return got
	}
	create := map[string]any{"id": device, "ttlSeconds": 60}
	read := map[string]any{"id": device}
	cancel := func(id, operation string) DiagnosticWindow {
		return call(diagnosticWindowCancel, operation, map[string]any{"id": device, "windowId": id})
	}
	// Force the predecessor to have a later timestamp than both successors.
	// No sleeps or scheduling assumptions. Each request is still authorized.
	n.f.now = baseline.Add(20 * time.Second)
	first := call(diagnosticWindowCreate, "first", create)
	if cancel(first.WindowID, "cancel first").State != "canceled" {
		t.Fatal("predecessor not canceled")
	}
	n.f.now = baseline.Add(10 * time.Second)
	second := call(diagnosticWindowCreate, "second", create)
	if second.RequestedAtMs >= first.RequestedAtMs || second.ExpiresAtMs-second.RequestedAtMs != 60_000 {
		t.Fatal("a timestamp was clamped or a deadline changed")
	}
	if got := call(diagnosticWindowGet, "read second", read); got != second || got.State != "requested" {
		t.Fatal("predecessor hid a live replacement")
	}
	closed := cancel(second.WindowID, "cancel second")
	if closed.State != "canceled" || call(diagnosticWindowGet, "read canceled", read) != closed {
		t.Fatal("most recent cancellation lost")
	}
	n.f.now = baseline
	third := call(diagnosticWindowCreate, "third", create)
	if third.RequestedAtMs >= second.RequestedAtMs || third.State != "requested" || third.ExpiresAtMs-third.RequestedAtMs != 60_000 {
		t.Fatal("invalid second replacement")
	}
	if got := call(diagnosticWindowCreate, "second", create); got != closed {
		t.Fatal("exact replay changed a canceled window")
	}
	if got := call(diagnosticWindowGet, "read third", read); got != third {
		t.Fatal("replay promoted a predecessor")
	}
	n.f.now = baseline.Add(68 * time.Second)
	if got := call(diagnosticWindowGet, "elapsed", read); got.State != "expired" || got.WindowID != third.WindowID {
		t.Fatal("predecessor hid an expired replacement")
	}
	var rows, maxOrder int
	if err := fixtureOwner.QueryRow("SELECT COUNT(*),MAX(request_order) FROM managed_diagnostic_windows WHERE device=$1", device).
		Scan(&rows, &maxOrder); err != nil || rows != 3 || maxOrder != 3 {
		t.Fatal("replay changed creation order", err)
	}
}

func TestDiagnosticWindowConcurrentCreateCommitsAtMostOneRequest(t *testing.T) {
	n, c, _, _ := layerPublisherFixture(t)
	requireWindowGrant(t, n, diagnosticWindowCreate, n.target.Device, n.f.now.Add(30*time.Second))
	type call struct {
		raw          []byte
		token, proof string
	}
	pending := make([]call, 2)
	for i, name := range []string{"concurrent diagnostic A", "concurrent diagnostic B"} {
		raw, controlToken, proof := configurationCall(t, n, c, diagnosticWindowCreate, identity.Hash([]byte(name)),
			map[string]any{"id": n.target.Device, "ttlSeconds": 900})
		pending[i] = call{raw, controlToken, proof}
	}
	type outcome struct {
		value any
		err   error
	}
	ready := make(chan struct{})
	completed := make(chan outcome, 2)
	for _, request := range pending {
		go func() {
			<-ready
			value, err := c.Dispatch(context.Background(), request.token, request.proof, request.raw, n.f.now)
			completed <- outcome{value, err}
		}()
	}
	close(ready)
	successes, conflicts := 0, 0
	for range pending {
		run := <-completed
		switch {
		case errors.Is(run.err, enrollment.ErrConflict):
			conflicts++
		case run.err == nil:
			successes++
			v, ok := run.value.(DiagnosticWindow)
			if !ok || v.State != "requested" || v.ExpiresAtMs != n.f.now.Add(30*time.Second).UnixMilli() {
				t.Fatal("window outlived authorized device ACL")
			}
		default:
			t.Fatal(run.err)
		}
	}
	if successes != 1 || conflicts != 1 {
		t.Fatal("concurrent create was not exclusive", successes, conflicts)
	}
	var count int
	if err := fixtureOwner.QueryRow(`SELECT count(*) FROM managed_diagnostic_windows`).Scan(&count); err != nil || count != 1 {
		t.Fatal("concurrent requests created additional rows", count, err)
	}
}
