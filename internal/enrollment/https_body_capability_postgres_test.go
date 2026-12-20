//go:build postgres

package enrollment

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
)

func TestCapabilitySchemaUpgradePreservesHistoryThroughSixteenthRevision(t *testing.T) {
	c := newCapabilityFixture(t)
	if _, err := fixtureOwner.Exec(`ALTER TABLE identity_capability_versions
        DROP CONSTRAINT identity_capability_versions_revision_check,
        ADD CONSTRAINT identity_capability_versions_revision_check CHECK(revision BETWEEN 1 AND 15)`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := fixtureOwner.Exec(capabilitySchema); err != nil {
			t.Error(err)
		}
	})
	add := func(feature string, head CapabilitySnapshot) CapabilitySnapshot {
		t.Helper()
		c.call(t, http.MethodPost, capabilityBody(t, feature, head, feature), http.StatusOK)
		if err := c.publisher.ApproveCapabilitiesOnce(t.Context(), c.f.now); err != nil {
			t.Fatal(err)
		}
		return c.snapshot(t)
	}
	head := c.snapshot(t)
	for _, feature := range append(makeLegacyCapabilityFixture()[3:], policy.RouteXHTTPXMux, policy.CellularDetectionCapability) {
		head = add(feature, head)
	}
	if head.Version != 15 || len(head.Capabilities) != 18 {
		t.Fatal("expected an existing full legacy head")
	}
	history := func() string {
		t.Helper()
		var rows int
		var chain string
		err := fixtureOwner.QueryRow(`SELECT count(*), string_agg(previous_hash || body_hash, '' ORDER BY revision)
            FROM identity_capability_versions WHERE device=$1 AND revision<=15`, c.session.DeviceID).Scan(&rows, &chain)
		if err != nil || rows != 15 {
			t.Fatal("legacy approval chain incomplete", err)
		}
		return chain
	}
	previous := history()
	for range 2 {
		if _, err := fixtureOwner.Exec(capabilitySchema); err != nil {
			t.Fatal(err)
		}
		if after := c.snapshot(t); after.Version != head.Version || after.Hash != head.Hash || history() != previous {
			t.Fatal("schema upgrade rewrote the approved head or its predecessors")
		}
	}
	expanded := add(policy.RouteHTTPSBody, head)
	var parent string
	err := fixtureOwner.QueryRow(`SELECT previous_hash FROM identity_capability_versions
        WHERE device=$1 AND revision=16 AND body_hash=$2`, c.session.DeviceID, expanded.Hash).Scan(&parent)
	if err != nil || parent != head.Hash || expanded.Version != 16 || len(expanded.Capabilities) != 19 ||
		!slices.Contains(expanded.Capabilities, policy.RouteHTTPSBody) || history() != previous {
		t.Fatal("sixteenth approval did not extend the same chain", err)
	}
	c.call(t, http.MethodPost, capabilityBody(t, "twentieth", expanded, "extra.feature.v1"), http.StatusUnauthorized)
	var original []byte
	if err := fixtureOwner.QueryRow(`SELECT request_body FROM identity_devices WHERE id=$1`, c.session.DeviceID).Scan(&original); err != nil || !bytes.Equal(original, c.original) || c.snapshot(t).Hash != expanded.Hash {
		t.Fatal("overflow changed approval or enrollment", err)
	}
}

func TestHTTPSBodyCapabilitySchemaRequiresExactOptIn(t *testing.T) {
	c := newCapabilityFixture(t)
	const path = "/v1/device/capabilities"
	original := c.call(t, http.MethodGet, nil, http.StatusOK).Body.Bytes()
	for _, tc := range []struct {
		values []string
		want   string
	}{
		{nil, "18/15"}, {[]string{""}, "18/15"}, {[]string{"0"}, "18/15"},
		{[]string{"1", "1"}, "18/15"}, {[]string{"1,1"}, "18/15"}, {[]string{" 1"}, "18/15"},
		{[]string{"1"}, "19/16"},
	} {
		req := httptest.NewRequest(http.MethodGet, c.f.origin+path, nil)
		req.RemoteAddr = "127.0.0.1:12345"
		req.Header.Set("Authorization", "DPoP "+c.session.AccessToken)
		req.Header.Set("DPoP", signed(t, c.key, http.MethodGet, c.f.origin+path, c.session.AccessToken, c.session.Nonce, nil, c.f.now))
		for _, value := range tc.values {
			req.Header.Add(acceptHTTPSBody, value)
		}
		res := httptest.NewRecorder()
		c.f.api.ServeHTTP(res, req)
		expect(t, res, http.StatusOK)
		if hints := res.Header().Values(deviceCapabilitySchemaHeader); len(hints) != 1 || hints[0] != tc.want || !bytes.Equal(res.Body.Bytes(), original) {
			t.Fatalf("capability opt-in %q did not preserve the snapshot with hint %s", tc.values, tc.want)
		}
	}
}

func TestCapabilityFreshEnrollmentCannotDeclareNineteen(t *testing.T) {
	f := newFixture(t, 2)
	k := key(t)
	caps := append(makeLegacyCapabilityFixture(), policy.RouteXHTTPXMux, policy.RouteHTTPSBody, policy.CellularDetectionCapability)
	const path = "/v1/devices/enroll"
	reject := func() {
		t.Helper()
		token := f.token(k)
		raw, err := json.Marshal(Request{random(), identity.PublicJWK(&k.PublicKey), caps})
		if err != nil {
			t.Fatal(err)
		}
		challenge := f.call(t, k, http.MethodPost, path, token, "", raw)
		expect(t, challenge, http.StatusUnauthorized)
		nonce := challenge.Header().Get("DPoP-Nonce")
		if nonce == "" {
			t.Fatal("nonce challenge missing")
		}
		reply := f.call(t, k, http.MethodPost, path, token, nonce, raw)
		expect(t, reply, http.StatusUnauthorized)
		if reply.Body.String() != "{\"code\":\"identity_invalid\"}\n" {
			t.Fatal("incorrect rejection for a fresh declaration")
		}
	}
	reject()
	var rows int
	if err := fixtureOwner.QueryRow(`SELECT count(*) FROM identity_devices`).Scan(&rows); err != nil || rows != 0 {
		t.Fatal("fresh declaration created a device", err)
	}
	session, original, _ := f.registerWithCapabilities(t, k, caps[:18])
	reject()
	var after []byte
	if err := fixtureOwner.QueryRow(`SELECT request_body FROM identity_devices WHERE id=$1 AND NOT approved`, session.DeviceID).Scan(&after); err != nil || !bytes.Equal(after, original) {
		t.Fatal("pending evidence was replaced before independent approval", err)
	}
}
