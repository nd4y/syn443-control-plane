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
		return c.fullSnapshot(t)
	}
	head := c.fullSnapshot(t)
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
		if after := c.fullSnapshot(t); after.Version != head.Version || after.Hash != head.Hash || history() != previous {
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
	if err := fixtureOwner.QueryRow(`SELECT request_body FROM identity_devices WHERE id=$1`, c.session.DeviceID).Scan(&original); err != nil || !bytes.Equal(original, c.original) || c.fullSnapshot(t).Hash != expanded.Hash {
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

// Old applications perform this authenticated GET before submitting the
// same-key enrollment. Modern ones need the full head even on the OIDC path.
func (c capabilityFixture) readGeneration(t *testing.T, oidc bool, status int, values ...string) CapabilitySnapshot {
	t.Helper()
	path, token, nonce := "/v1/device/capabilities", c.session.AccessToken, c.session.Nonce
	if oidc {
		path = "/v1/devices/capabilities"
		token = c.f.token(c.key)
		c.f.v.mu.Lock()
		p := c.f.v.principals[token]
		p.Scope = "syn443.enroll"
		p.Expires = c.f.now.Unix() + 300
		c.f.v.principals[token] = p
		c.f.v.mu.Unlock()
		challenge := c.f.call(t, c.key, http.MethodGet, path, token, "", nil)
		expect(t, challenge, http.StatusUnauthorized)
		nonce = challenge.Header().Get("DPoP-Nonce")
	}
	req := httptest.NewRequest(http.MethodGet, c.f.origin+path, nil)
	req.RemoteAddr = "127.0.0.1:12345"
	req.Header.Set("Authorization", "DPoP "+token)
	req.Header.Set("DPoP", signed(t, c.key, http.MethodGet, c.f.origin+path, token, nonce, nil, c.f.now))
	for _, value := range values {
		req.Header.Add(acceptHTTPSBody, value)
	}
	res := httptest.NewRecorder()
	c.f.api.ServeHTTP(res, req)
	expect(t, res, status)
	if status != http.StatusOK {
		if res.Body.String() != "{\"code\":\"client_capability_required\"}\n" || res.Header().Get(deviceCapabilitySchemaHeader) != "" {
			t.Fatal("unsupported reader received snapshot details")
		}
		return CapabilitySnapshot{}
	}
	if !oidc {
		want := "18/15"
		if slices.Equal(values, []string{"1"}) {
			want = "19/16"
		}
		if !slices.Equal(res.Header().Values(deviceCapabilitySchemaHeader), []string{want}) {
			t.Fatal("wrong reader schema")
		}
	}
	// The HTTP response flattens the embedded CapabilityState. Use its
	// actual wire keys with the strict decoder, including revision zero.
	var wire struct {
		Version       *int64   `json:"version"`
		Hash          string   `json:"hash"`
		Capabilities  []string `json:"capabilities"`
		AuthorityHash string   `json:"authorityHash"`
	}
	if err := identity.Decode(res.Body.Bytes(), &wire, true); err != nil || wire.Version == nil || wire.Hash == "" || len(wire.Capabilities) == 0 || wire.AuthorityHash == "" {
		t.Fatal("invalid authenticated capability snapshot", err)
	}
	return CapabilitySnapshot{
		CapabilityState: CapabilityState{Version: *wire.Version, Hash: wire.Hash, Capabilities: wire.Capabilities},
		AuthorityHash:   wire.AuthorityHash,
	}
}

func (c capabilityFixture) fullSnapshot(t *testing.T) CapabilitySnapshot {
	return c.readGeneration(t, false, http.StatusOK, "1")
}

func TestBodySnapshotRollbackRequiresRealPredecessorOnBothReadPaths(t *testing.T) {
	legacy := makeLegacyCapabilityFixture()
	xmux := append(slices.Clone(legacy), policy.RouteXHTTPXMux)
	body := append(slices.Clone(xmux), policy.RouteHTTPSBody)
	for _, tc := range []struct {
		name        string
		initial     []string
		steps       [][]string
		predecessor int
	}{
		{"xmux-then-body", xmux, [][]string{{policy.RouteHTTPSBody}}, 0},
		{"body-without-xmux", legacy, [][]string{{policy.RouteHTTPSBody}}, 0},
		{"body-then-xmux", legacy, [][]string{{policy.RouteHTTPSBody}, {policy.RouteXHTTPXMux}}, 0},
		{"body-detector-xmux", legacy, [][]string{{policy.RouteHTTPSBody}, {policy.CellularDetectionCapability}, {policy.RouteXHTTPXMux}}, 0},
		{"detector-xmux-body", legacy, [][]string{{policy.CellularDetectionCapability}, {policy.RouteXHTTPXMux}, {policy.RouteHTTPSBody}}, 0},
		{"detector-body-xmux", legacy, [][]string{{policy.CellularDetectionCapability}, {policy.RouteHTTPSBody}, {policy.RouteXHTTPXMux}}, 0},
		{"detector-first", legacy, [][]string{{policy.RouteXHTTPXMux}, {policy.CellularDetectionCapability}, {policy.RouteHTTPSBody}}, 1},
		{"body-first", legacy, [][]string{{policy.RouteXHTTPXMux}, {policy.RouteHTTPSBody}, {policy.CellularDetectionCapability}}, 1},
		{"skipped-xmux", legacy, [][]string{{policy.RouteXHTTPXMux, policy.CellularDetectionCapability, policy.RouteHTTPSBody}}, 0},
		{"fresh-body", body, nil, -1},
		{"never-approved-xmux", body, [][]string{{policy.CellularDetectionCapability}}, -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, 2)
			k := key(t)
			session, original, _ := f.registerWithCapabilities(t, k, tc.initial)
			c := capabilityFixture{f: f, key: k, session: session, publisher: f.publisher()}
			if err := c.publisher.RunOnce(t.Context(), f.now); err != nil {
				t.Fatal(err)
			}
			history := []CapabilitySnapshot{c.fullSnapshot(t)}
			for _, step := range tc.steps {
				before := history[len(history)-1]
				c.call(t, "POST", capabilityBody(t, before.Hash, before, step...), http.StatusOK)
				if err := c.publisher.ApproveCapabilitiesOnce(t.Context(), f.now); err != nil {
					t.Fatal(err)
				}
				history = append(history, c.fullSnapshot(t))
			}
			head := history[len(history)-1]
			same := func(a, b CapabilitySnapshot) bool {
				return a.Hash == b.Hash && a.Version == b.Version && a.AuthorityHash == b.AuthorityHash && slices.Equal(a.Capabilities, b.Capabilities)
			}
			var observed CapabilitySnapshot
			for _, oidc := range []bool{false, true} {
				if !same(head, c.readGeneration(t, oidc, http.StatusOK, "1")) {
					t.Fatal("opted-in reader lost the approved head")
				}
				for _, values := range [][]string{nil, {"0"}, {"1", "1"}} {
					if tc.predecessor < 0 {
						c.readGeneration(t, oidc, http.StatusConflict, values...)
						continue
					}
					observed = c.readGeneration(t, oidc, http.StatusOK, values...)
					if !same(observed, history[tc.predecessor]) {
						t.Fatal("legacy read is not the exact approved revision")
					}
				}
			}
			if tc.predecessor >= 0 {
				c.call(t, "POST", capabilityBody(t, "stale head", observed, policy.RouteHTTPSBody), http.StatusConflict)
				token := f.token(k)
				const path = "/v1/devices/enroll"
				raw, err := json.Marshal(Request{random(), identity.PublicJWK(&k.PublicKey), observed.Capabilities})
				if err != nil {
					t.Fatal(err)
				}
				challenge := f.call(t, k, "POST", path, token, "", raw)
				expect(t, challenge, http.StatusUnauthorized)
				enrolled := f.call(t, k, "POST", path, token, challenge.Header().Get("DPoP-Nonce"), raw)
				expect(t, enrolled, http.StatusOK)
				var renewed Session
				if err := identity.Decode(enrolled.Body.Bytes(), &renewed, true); err != nil || renewed.DeviceID != session.DeviceID || renewed.AccessToken == "" || renewed.AccessToken == session.AccessToken {
					t.Fatal("wrong session on rollback", err)
				}
				c.session = renewed
			}
			var stored []byte
			if err := fixtureOwner.QueryRow("SELECT request_body FROM identity_devices WHERE id=$1", session.DeviceID).Scan(&stored); err != nil || !bytes.Equal(stored, original) || !same(head, c.fullSnapshot(t)) {
				t.Fatal("reader negotiation changed enrollment or approvals", err)
			}
		})
	}
}
