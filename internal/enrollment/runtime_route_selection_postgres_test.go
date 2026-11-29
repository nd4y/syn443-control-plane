//go:build postgres

package enrollment

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestRuntimeRouteObservationV2NeedsIntakeAndExactCurrentPolicy(t *testing.T) {
	f := newFixture(t, 1)
	f.api.Clock = func() time.Time { return f.now }
	engine := []byte(`{"outbounds":[{"type":"http","tag":"primary","server":"one.example.invalid","server_port":443},{"type":"http","tag":"reserve","server":"two.example.invalid","server_port":443},{"type":"selector","tag":"pick","outbounds":["primary"],"default":"primary"}],"route":{"final":"pick"}}`)
	hash := sha256.Sum256(engine)
	f.grant.Template.EngineConfigB64 = b64.EncodeToString(engine)
	f.grant.Template.ContentHash = hex.EncodeToString(hash[:])
	if err := Authorize(t.Context(), fixtureOwner, f.grant, f.now); err != nil {
		t.Fatal(err)
	}
	k := key(t)
	session, _, _ := f.register(t, k)
	publisher := f.publisher()
	if err := publisher.publish(t.Context(), session.DeviceID, f.now); err != nil {
		t.Fatal(err)
	}
	get := func() (body, version, telemetry string) {
		t.Helper()
		r := f.call(t, k, "GET", "/v1/device/policy", session.AccessToken, session.Nonce, nil)
		expect(t, r, http.StatusOK)
		return r.Body.String(), r.Header().Get(runtimeObservationVersionHeader), r.Header().Get("X-SYN443-Telemetry")
	}
	post := func(raw []byte, status int) {
		t.Helper()
		expect(t, f.call(t, k, "POST", runtimeObservationPath, session.AccessToken, session.Nonce, raw), status)
	}
	original, version, telemetry := get()
	if version != "" || telemetry != "" {
		t.Fatal("disabled intake advertised extended reporting")
	}
	unauthenticated := f.rawCall("GET", "/v1/device/policy", "", "", nil)
	expect(t, unauthenticated, http.StatusUnauthorized)
	if unauthenticated.Header().Get(runtimeObservationVersionHeader) != "" {
		t.Fatal("an unauthenticated policy response advertised route reporting")
	}

	route := RuntimeRouteSelection{SelectorIndex: 2, MemberIndex: 0, ObservedAtMs: f.now.UnixMilli()}
	report := RuntimeObservation{Version: 2, Sequence: 1, Build: 74, Phase: "online", PolicyRevision: 1,
		EngineKnown: true, EngineActive: true, Network: "wifi", SampledAtMs: f.now.UnixMilli(), SelectedRoute: &route}
	post(runtimeBody(report), http.StatusForbidden)
	legacy := report
	legacy.Version, legacy.SelectedRoute = 1, nil
	post(runtimeBody(legacy), http.StatusNoContent)
	f.api.ExternalTelemetry = true
	originalAfter, version, telemetry := get()
	if version != "2" || telemetry != "1" || original != originalAfter {
		t.Fatal("intake negotiation changed the signed policy or omitted the new version")
	}

	f.now = f.now.Add(31 * time.Second)
	report.Sequence, report.SampledAtMs, route.ObservedAtMs = 2, f.now.UnixMilli(), f.now.UnixMilli()-2_000
	wrongKey := key(t)
	expect(t, f.call(t, wrongKey, "POST", runtimeObservationPath, session.AccessToken, session.Nonce, runtimeBody(report)), http.StatusForbidden)
	invalid := report
	invalidRoute := route
	invalid.SelectedRoute = &invalidRoute
	invalidRoute.MemberIndex = 1
	post(runtimeBody(invalid), http.StatusForbidden)
	invalidRoute.SelectorIndex, invalidRoute.MemberIndex = 0, 2
	post(runtimeBody(invalid), http.StatusForbidden)
	invalid.PolicyRevision = 2
	post(runtimeBody(invalid), http.StatusForbidden)
	body := runtimeBody(report)
	post(body, http.StatusNoContent)
	read := func() (sequence, received int64, persisted []byte) {
		t.Helper()
		err := fixtureOwner.QueryRow(`SELECT sequence,received_at_ms,selected_route FROM identity_runtime_observations WHERE device=$1`, session.DeviceID).
			Scan(&sequence, &received, &persisted)
		if err != nil {
			t.Fatal(err)
		}
		return
	}
	sequence, received, selected := read()
	var persisted storedRuntimeRoute
	if sequence != 2 || json.Unmarshal(selected, &persisted) != nil || persisted.Selection != route ||
		persisted.Sequence != sequence || persisted.ReceivedAtMs != received || len(persisted.PublicationHash) != 64 {
		t.Fatal("route was not recorded with its bound observation and issued policy")
	}
	f.now = f.now.Add(2 * time.Second)
	post(body, http.StatusNoContent)
	duplicate := strings.Replace(string(body), `"selectorIndex":2`, `"selectorIndex":2,"selectorIndex":2`, 1)
	post([]byte(duplicate), http.StatusUnauthorized)
	f.now = f.now.Add(61 * time.Second)
	stale := report
	stale.Sequence, stale.SampledAtMs = 3, f.now.UnixMilli()-1_000
	expired := route
	expired.ObservedAtMs = stale.SampledAtMs - 60_000
	stale.SelectedRoute = &expired
	post(runtimeBody(stale), http.StatusConflict)
	gotSequence, gotReceived, gotSelected := read()
	if gotSequence != sequence || gotReceived != received || !bytes.Equal(gotSelected, selected) {
		t.Fatal("a replay or rejected selection changed the last good report")
	}
	legacy.Sequence, legacy.SampledAtMs, legacy.Phase, legacy.EngineActive = 3, f.now.UnixMilli(), "off", false
	post(runtimeBody(legacy), http.StatusNoContent)
	if _, _, route := read(); route != nil {
		t.Fatal("legacy off observation retained the previous selection")
	}
	if err := publisher.publish(t.Context(), session.DeviceID, f.now); err != nil {
		t.Fatal(err)
	}
	report.Sequence, report.SampledAtMs, route.ObservedAtMs = 4, f.now.UnixMilli(), f.now.UnixMilli()
	post(runtimeBody(report), http.StatusForbidden)
}
