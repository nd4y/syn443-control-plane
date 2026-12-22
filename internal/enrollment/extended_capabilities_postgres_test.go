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

func extendedEnrollment(t *testing.T, initial []string) capabilityFixture {
	t.Helper()
	f := newFixture(t, 1)
	k := key(t)
	session, original, _ := f.registerWithCapabilities(t, k, initial)
	c := capabilityFixture{f: f, key: k, session: session, original: original, publisher: f.publisher()}
	if err := c.publisher.RunOnce(t.Context(), f.now); err != nil {
		t.Fatal("initial capability approval", err)
	}
	return c
}

func (c capabilityFixture) extendedRequest(t *testing.T, raw []byte, body, extended []string, status int) *httptest.ResponseRecorder {
	t.Helper()
	uri := c.f.origin + "/v1/device/capabilities"
	method := http.MethodGet
	if raw != nil {
		method = http.MethodPost
	}
	r := httptest.NewRequest(method, uri, bytes.NewReader(raw))
	r.RemoteAddr = "127.0.0.1:12345"
	if raw != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	r.Header.Set("Authorization", "DPoP "+c.session.AccessToken)
	r.Header.Set("DPoP", signed(t, c.key, method, uri, c.session.AccessToken, c.session.Nonce, raw, c.f.now))
	for _, value := range body {
		r.Header.Add("X-SYN443-Accept-HTTPS-Body", value)
	}
	for _, value := range extended {
		r.Header.Add("X-SYN443-Accept-Extended-Capabilities", value)
	}
	response := httptest.NewRecorder()
	c.f.api.ServeHTTP(response, r)
	if response.Code != status {
		t.Fatalf("capability %s returned %d, expected %d", method, response.Code, status)
	}
	var hints []string
	if method == http.MethodGet && status == http.StatusOK {
		hints = []string{"18/15"}
		if slices.Equal(body, []string{"1"}) {
			hints[0] = "19/16"
			if slices.Equal(extended, []string{"1"}) {
				hints[0] = "22/19"
			}
		}
	}
	if !slices.Equal(response.Header().Values("X-SYN443-Device-Capability-Schema"), hints) {
		t.Fatal("wrong capability reader generation")
	}
	if status == http.StatusUnauthorized && response.Body.String() != "{\"code\":\"identity_invalid\"}\n" {
		t.Fatal("unexpected rejection of extended capability input")
	}
	return response
}

func (c capabilityFixture) extendedHead(t *testing.T) CapabilitySnapshot {
	t.Helper()
	r := c.extendedRequest(t, nil, []string{"1"}, []string{"1"}, http.StatusOK)
	var head CapabilitySnapshot
	if err := json.Unmarshal(r.Body.Bytes(), &head); err != nil || head.AuthorityHash == "" || len(head.Capabilities) < 3 {
		t.Fatal("invalid extended snapshot", err)
	}
	canonical, err := json.Marshal(head.Capabilities)
	if err != nil || !slices.IsSorted(head.Capabilities) || identity.Hash(canonical) != head.Hash {
		t.Fatal("extended snapshot lost the canonical capability set")
	}
	return head
}

func requireSameAvailability(t *testing.T, got, want CapabilitySnapshot) {
	t.Helper()
	if got.Version != want.Version || got.Hash != want.Hash || got.AuthorityHash != want.AuthorityHash ||
		!slices.Equal(got.Capabilities, want.Capabilities) {
		t.Fatal("capability reader did not receive the exact approved version")
	}
}

func (c capabilityFixture) extendHead(t *testing.T, before CapabilitySnapshot, extra ...string) CapabilitySnapshot {
	t.Helper()
	raw := capabilityBody(t, before.Hash, before, extra...)
	r := c.extendedRequest(t, raw, []string{"1"}, []string{"1"}, http.StatusOK)
	var receipt CapabilityRequestView
	if err := json.Unmarshal(r.Body.Bytes(), &receipt); err != nil || receipt.State != "queued" || receipt.RequestID != identity.Hash([]byte(before.Hash)) {
		t.Fatal("proposal skipped independent approval")
	}
	if err := c.publisher.ApproveCapabilitiesOnce(t.Context(), c.f.now); err != nil {
		t.Fatal("independent approval", err)
	}
	next := c.extendedHead(t)
	want := slices.Concat(before.Capabilities, extra)
	slices.Sort(want)
	if next.Version != before.Version+1 || next.AuthorityHash != before.AuthorityHash || !slices.Equal(next.Capabilities, want) {
		t.Fatal("approval did not extend the same device by the requested set")
	}
	return next
}

func (c capabilityFixture) checkExtendedHistory(t *testing.T, head CapabilitySnapshot) {
	t.Helper()
	requireSameAvailability(t, c.extendedHead(t), head)
	thumb, err := identity.PublicJWK(&c.key.PublicKey).Thumbprint()
	if err != nil {
		t.Fatal(err)
	}
	var stored []byte
	var pending, versions int64
	err = fixtureOwner.QueryRowContext(t.Context(), `SELECT d.request_body,
		(SELECT count(*) FROM identity_capability_requests WHERE device=d.id AND state='queued'),
		(SELECT count(*) FROM identity_capability_versions WHERE device=d.id)
		FROM identity_devices d JOIN identity_capability_heads h ON h.device=d.id
		WHERE d.id=$1 AND d.jkt=$2 AND d.approved AND d.active AND h.revision=$3 AND h.body_hash=$4`,
		c.session.DeviceID, thumb, head.Version, head.Hash).Scan(&stored, &pending, &versions)
	if err != nil || pending != 0 || versions != head.Version || !bytes.Equal(stored, c.original) {
		t.Fatal("capability negotiation changed original enrollment or approved history", err)
	}
}

func TestExtendedCapabilitiesRequireBothOptInsAndPreserveSameKeyReauthentication(t *testing.T) {
	initial := append(makeLegacyCapabilityFixture(), policy.RouteXHTTPXMux, policy.RouteHTTPSBody)
	c := extendedEnrollment(t, initial)
	first := c.fullSnapshot(t)
	if first.Version != 0 || len(first.Capabilities) != 18 {
		t.Fatal("missing original 18-name approval")
	}
	before := c.extendHead(t, first, policy.CellularDetectionCapability)
	extra := []string{"netbird.direct", "netbird.vless", policy.NetBirdRestricted}
	upgrade := capabilityBody(t, before.Hash, before, extra...)
	yes := []string{"1"}
	c.extendedRequest(t, upgrade, nil, nil, http.StatusUnauthorized)
	for _, invalid := range [][]string{nil, {""}, {"0"}, {"1", "1"}, {"1,1"}, {" 1"}} {
		c.extendedRequest(t, upgrade, yes, invalid, http.StatusUnauthorized)
		c.extendedRequest(t, upgrade, invalid, yes, http.StatusUnauthorized)
	}
	c.checkExtendedHistory(t, before)
	head := c.extendHead(t, before, extra...)
	if len(head.Capabilities) != 22 {
		t.Fatal("missing full 22-name approval")
	}
	// The older client discovers the approved 19-name revision before
	// reauthentication. It must not select the also approved 18-name one.
	requireSameAvailability(t, c.fullSnapshot(t), before)
	for _, invalid := range [][]string{{"0"}, {"1", "1"}, {"1,1"}, {" 1"}} {
		r := c.extendedRequest(t, nil, yes, invalid, http.StatusOK)
		var observed CapabilitySnapshot
		if err := json.Unmarshal(r.Body.Bytes(), &observed); err != nil {
			t.Fatal("malformed predecessor snapshot", err)
		}
		requireSameAvailability(t, observed, before)
	}
	legacy := c.readGeneration(t, true, http.StatusOK, "1")
	requireSameAvailability(t, legacy, before)
	const path = "/v1/devices/enroll"
	token := c.f.token(c.key)
	raw, err := json.Marshal(Request{random(), identity.PublicJWK(&c.key.PublicKey), legacy.Capabilities})
	if err != nil {
		t.Fatal(err)
	}
	challenge := c.f.call(t, c.key, http.MethodPost, path, token, "", raw)
	if challenge.Code != http.StatusUnauthorized || challenge.Header().Get("DPoP-Nonce") == "" {
		t.Fatal("missing same-key enrollment challenge")
	}
	renewed := c.f.call(t, c.key, http.MethodPost, path, token, challenge.Header().Get("DPoP-Nonce"), raw)
	var session Session
	if renewed.Code != http.StatusOK || identity.Decode(renewed.Body.Bytes(), &session, true) != nil ||
		session.DeviceID != c.session.DeviceID || session.AccessToken == "" || session.AccessToken == c.session.AccessToken {
		t.Fatal("legacy client did not renew the original device session")
	}
	c.session = session
	requireSameAvailability(t, c.fullSnapshot(t), before)
	c.checkExtendedHistory(t, head)
}

func TestExtendedCapabilitiesBatchRetainsApprovedEighteen(t *testing.T) {
	c := extendedEnrollment(t, append(makeLegacyCapabilityFixture(), policy.RouteXHTTPXMux, policy.RouteHTTPSBody))
	initial := c.fullSnapshot(t)
	head := c.extendHead(t, initial, policy.CellularDetectionCapability, "netbird.direct", "netbird.vless", policy.NetBirdRestricted)
	// No 19-name snapshot ever existed. Return the immutable enrollment
	// itself, not a projection silently granting the detector to an old APK.
	for _, oidc := range []bool{false, true} {
		requireSameAvailability(t, c.readGeneration(t, oidc, http.StatusOK, "1"), initial)
	}
	c.checkExtendedHistory(t, head)
}

func TestExtendedBatchFromLegacyRetainsBothReaderGenerations(t *testing.T) {
	names := append(makeLegacyCapabilityFixture(), policy.RouteXHTTPXMux, policy.CellularDetectionCapability,
		policy.RouteHTTPSBody, "netbird.direct", "netbird.vless", policy.NetBirdRestricted)
	for _, tc := range []struct {
		name  string
		count int
	}{
		{"legacy-16", 16},
		{"xmux-17", 17},
		{"xmux-detector-18", 18},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := extendedEnrollment(t, names[:tc.count:tc.count])
			original := c.extendedHead(t)
			if original.Version != 0 || len(original.Capabilities) != tc.count {
				t.Fatal("unexpected original enrollment")
			}
			head := c.extendHead(t, original, names[tc.count:]...)
			if head.Version != 1 || len(head.Capabilities) != 22 {
				t.Fatal("expected a single batch approval to 22 names")
			}
			// No intermediate version exists. Both readers must receive the
			// original, including an already approved detector on a pre-body APK.
			for _, oidc := range []bool{false, true} {
				requireSameAvailability(t, c.readGeneration(t, oidc, http.StatusOK), original)
				requireSameAvailability(t, c.readGeneration(t, oidc, http.StatusOK, "1"), original)
			}
			c.checkExtendedHistory(t, head)
		})
	}
}

func TestExtendedIntermediateNetBirdApprovalPreservesDetectorReader(t *testing.T) {
	initial := append(makeLegacyCapabilityFixture(), policy.RouteXHTTPXMux, policy.CellularDetectionCapability)
	c := extendedEnrollment(t, initial)
	before := c.extendedHead(t)
	head := c.extendHead(t, before, "netbird.direct")
	for _, oidc := range []bool{false, true} {
		requireSameAvailability(t, c.readGeneration(t, oidc, http.StatusOK), before)
		requireSameAvailability(t, c.readGeneration(t, oidc, http.StatusOK, "1"), before)
	}
	c.checkExtendedHistory(t, head)
}

func TestExtendedCapabilitiesNeverInventBodyReaderPredecessor(t *testing.T) {
	// The original enrollment already included direct. Removing it would
	// create a plausible but never approved 19-name declaration.
	initial := append(makeLegacyCapabilityFixture(), policy.RouteHTTPSBody, "netbird.direct")
	c := extendedEnrollment(t, initial)
	head := c.extendHead(t, c.fullSnapshot(t), policy.RouteXHTTPXMux, policy.CellularDetectionCapability,
		"netbird.vless", policy.NetBirdRestricted)
	for _, oidc := range []bool{false, true} {
		c.readGeneration(t, oidc, http.StatusConflict, "1")
	}
	c.checkExtendedHistory(t, head)
}

func TestExtendedCapabilityRevisionNineteenRetainsLegacyApproval(t *testing.T) {
	c := newCapabilityFixture(t)
	head := c.extendedHead(t)
	yes := []string{"1"}
	for _, invalid := range [][]string{nil, {""}, {"0"}, {"1", "1"}, {"1,1"}, {"1 "}} {
		c.extendedRequest(t, nil, invalid, yes, http.StatusOK)
		c.extendedRequest(t, nil, yes, invalid, http.StatusOK)
	}
	for _, name := range append(makeLegacyCapabilityFixture()[3:], policy.RouteXHTTPXMux, policy.RouteHTTPSBody, policy.CellularDetectionCapability) {
		head = c.extendHead(t, head, name)
	}
	if head.Version != 16 || len(head.Capabilities) != 19 {
		t.Fatal("legacy approvals did not reach revision 16")
	}
	// Exercise the actual schema upgrade with all sixteen revisions present.
	if _, err := fixtureOwner.Exec(`ALTER TABLE identity_capability_versions
		DROP CONSTRAINT identity_capability_versions_revision_check,
		ADD CONSTRAINT identity_capability_versions_revision_check CHECK(revision BETWEEN 1 AND 16)`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := fixtureOwner.Exec(capabilitySchema); err != nil {
			t.Error(err)
		}
	})
	for i := 0; i < 2; i++ {
		if _, err := fixtureOwner.Exec(capabilitySchema); err != nil {
			t.Fatal(err)
		}
		c.checkExtendedHistory(t, head)
	}
	legacy := head
	for _, name := range []string{"netbird.direct", "netbird.vless", policy.NetBirdRestricted} {
		head = c.extendHead(t, head, name)
		requireSameAvailability(t, c.fullSnapshot(t), legacy)
	}
	if head.Version != 19 || len(head.Capabilities) != 22 {
		t.Fatal("failed to reach the final approval revision")
	}
	c.extendedRequest(t, capabilityBody(t, "overflow", head, "extra.feature.v1"), yes, yes, http.StatusUnauthorized)
	c.checkExtendedHistory(t, head)
}
