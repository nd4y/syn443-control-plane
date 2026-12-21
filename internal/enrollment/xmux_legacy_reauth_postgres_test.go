//go:build postgres

package enrollment

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"testing"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
)

type legacyCapabilityCase struct {
	name     string
	initial  []string
	steps    [][]string
	declared []string
	want     int
}

func makeLegacyCapabilityFixture() []string {
	legacy := []string{"engine-config.v1", "tun.lease.v1", "policy.keybound.v2"}
	for i := range 13 {
		legacy = append(legacy, fmt.Sprintf("synthetic.fixture-%d.v1", i))
	}
	return legacy
}

func TestLegacyXMuxReauthenticationPreservesApprovedHead(t *testing.T) {
	legacy := makeLegacyCapabilityFixture()
	xmux := [][]string{{policy.RouteXHTTPXMux}}
	testLegacyCapabilityEnrollment(t, 17, []legacyCapabilityCase{
		{"exact-approved-predecessor", legacy, xmux, legacy, http.StatusOK},
		{"different-declaration", legacy, xmux,
			append(append([]string(nil), legacy[:15]...), "synthetic.different.v1"), http.StatusConflict},
		{"never-approved-projection", legacy[:15], [][]string{{legacy[15], policy.RouteXHTTPXMux}}, legacy, http.StatusConflict},
		{"fresh-seventeen-has-no-predecessor", append(append([]string(nil), legacy...), policy.RouteXHTTPXMux),
			nil, legacy, http.StatusConflict},
	})
}

func TestCellularCapabilityReauthenticationRequiresRealApprovedAncestors(t *testing.T) {
	legacy := makeLegacyCapabilityFixture()
	xmux := append(slices.Clone(legacy), policy.RouteXHTTPXMux)
	fresh := append(slices.Clone(xmux), policy.CellularDetectionCapability)
	staged := [][]string{{policy.RouteXHTTPXMux}, {policy.CellularDetectionCapability}}
	direct := [][]string{{policy.RouteXHTTPXMux, policy.CellularDetectionCapability}}
	testLegacyCapabilityEnrollment(t, 18, []legacyCapabilityCase{
		{"immediate-seventeen", legacy, staged, xmux, http.StatusOK},
		{"preceding-sixteen", legacy, staged, legacy, http.StatusOK},
		{"direct-sixteen", legacy, direct, legacy, http.StatusOK},
		{"direct-has-no-seventeen", legacy, direct, xmux, http.StatusConflict},
		{"fresh-has-no-seventeen", fresh, nil, xmux, http.StatusConflict},
		{"fresh-has-no-sixteen", fresh, nil, legacy, http.StatusConflict},
	})
}

func TestHTTPSBodyReauthenticationRequiresRealApprovedAncestors(t *testing.T) {
	legacy := makeLegacyCapabilityFixture()
	xmux := append(slices.Clone(legacy), policy.RouteXHTTPXMux)
	detector := append(slices.Clone(xmux), policy.CellularDetectionCapability)
	body := append(slices.Clone(xmux), policy.RouteHTTPSBody)
	both := append(slices.Clone(detector), policy.RouteHTTPSBody)
	staged := [][]string{{policy.RouteXHTTPXMux}, {policy.CellularDetectionCapability}, {policy.RouteHTTPSBody}}
	direct := [][]string{{policy.RouteXHTTPXMux, policy.CellularDetectionCapability, policy.RouteHTTPSBody}}
	testLegacyCapabilityEnrollment(t, 19, []legacyCapabilityCase{
		{"exact-nineteen", legacy, staged, both, http.StatusOK},
		{"detector-first", legacy, staged, detector, http.StatusOK},
		{"body-first", body, [][]string{{policy.CellularDetectionCapability}}, body, http.StatusOK},
		{"approved-seventeen", legacy, staged, xmux, http.StatusOK},
		{"approved-sixteen", legacy, staged, legacy, http.StatusOK},
		{"direct-sixteen", legacy, direct, legacy, http.StatusOK},
		{"skipped-seventeen", legacy, direct, xmux, http.StatusConflict},
		{"never-approved-body-first", legacy, staged, body, http.StatusConflict},
		{"invalid-projection", legacy, staged, append(slices.Clone(legacy), policy.RouteHTTPSBody), http.StatusConflict},
	})
	testLegacyCapabilityEnrollment(t, 18, []legacyCapabilityCase{
		{"body-after-xmux", xmux, [][]string{{policy.RouteHTTPSBody}}, xmux, http.StatusOK},
		{"fresh-body-no-predecessor", body, nil, xmux, http.StatusConflict},
	})
}

func testLegacyCapabilityEnrollment(t *testing.T, latestCount int, cases []legacyCapabilityCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, 2)
			ctx := context.Background()
			k := key(t)
			session, original, _ := f.registerWithCapabilities(t, k, tc.initial)
			c := capabilityFixture{f: f, key: k, session: session, publisher: f.publisher()}
			if err := c.publisher.RunOnce(ctx, f.now); err != nil {
				t.Fatal("publish classic assignment", err)
			}
			const policyPath = "/v1/device/policy"
			current := f.call(t, k, "GET", policyPath, session.AccessToken, session.Nonce, nil)
			expect(t, current, http.StatusOK)

			for index, added := range tc.steps {
				c.call(t, "POST", capabilityBody(t, fmt.Sprintf("%s-step-%d", tc.name, index), c.fullSnapshot(t), added...), http.StatusOK)
				if err := c.publisher.ApproveCapabilitiesOnce(ctx, f.now); err != nil {
					t.Fatal("approve exact availability", err)
				}
			}
			before := c.fullSnapshot(t)
			if len(before.Capabilities) != latestCount {
				t.Fatal("expanded capability head missing")
			}

			const enroll = "/v1/devices/enroll"
			oidc := f.token(k)
			body, err := json.Marshal(Request{random(), identity.PublicJWK(&k.PublicKey), tc.declared})
			if err != nil {
				t.Fatal(err)
			}
			challenge := f.call(t, k, "POST", enroll, oidc, "", body)
			expect(t, challenge, http.StatusUnauthorized)
			nonce := challenge.Header().Get("DPoP-Nonce")
			reply := f.call(t, k, "POST", enroll, oidc, nonce, body)
			expect(t, reply, tc.want)

			if tc.want == http.StatusOK {
				var same Session
				if err := identity.Decode(reply.Body.Bytes(), &same, true); err != nil ||
					same.DeviceID != session.DeviceID || same.AccessToken == session.AccessToken {
					t.Fatal("same enrolled device did not receive a fresh session", err)
				}
				c.session = same
				replayed := f.call(t, k, "POST", enroll, oidc, nonce, body)
				expect(t, replayed, http.StatusOK)
				if !bytes.Equal(replayed.Body.Bytes(), reply.Body.Bytes()) {
					t.Fatal("exact retry changed the returned session")
				}
			} else if reply.Body.String() != "{\"code\":\"capabilities_update_required\"}\n" {
				t.Fatal("unapproved capability mismatch returned an unexpected decision")
			}

			served := f.call(t, k, "GET", policyPath, c.session.AccessToken, c.session.Nonce, nil)
			expect(t, served, http.StatusOK)
			if !bytes.Equal(served.Body.Bytes(), current.Body.Bytes()) {
				t.Fatal("reauthentication altered the classic signed publication")
			}
			observed := c.fullSnapshot(t)
			var stored []byte
			err = fixtureOwner.QueryRow("SELECT request_body FROM identity_devices WHERE id=$1", session.DeviceID).Scan(&stored)
			if err != nil || !bytes.Equal(stored, original) || observed.Version != before.Version || observed.Hash != before.Hash {
				t.Fatal("original enrollment or independently approved head changed", err)
			}
		})
	}
}
