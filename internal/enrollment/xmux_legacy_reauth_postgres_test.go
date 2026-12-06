//go:build postgres

package enrollment

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
)

func TestLegacyXMuxReauthenticationPreservesApprovedHead(t *testing.T) {
	legacy := []string{"engine-config.v1", "tun.lease.v1", "policy.keybound.v2"}
	for i := range 13 {
		legacy = append(legacy, fmt.Sprintf("synthetic.fixture-%d.v1", i))
	}
	for _, tc := range []struct {
		name     string
		initial  []string
		add      []string
		declared []string
		want     int
	}{
		{"exact-approved-predecessor", legacy, []string{policy.RouteXHTTPXMux}, legacy, http.StatusOK},
		{"different-declaration", legacy, []string{policy.RouteXHTTPXMux},
			append(append([]string(nil), legacy[:15]...), "synthetic.different.v1"), http.StatusConflict},
		{"never-approved-projection", legacy[:15], []string{legacy[15], policy.RouteXHTTPXMux}, legacy, http.StatusConflict},
		{"fresh-seventeen-has-no-predecessor", append(append([]string(nil), legacy...), policy.RouteXHTTPXMux),
			nil, legacy, http.StatusConflict},
	} {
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

			if len(tc.add) != 0 {
				c.call(t, "POST", capabilityBody(t, tc.name, c.snapshot(t), tc.add...), http.StatusOK)
				if err := c.publisher.ApproveCapabilitiesOnce(ctx, f.now); err != nil {
					t.Fatal("approve exact availability", err)
				}
			}
			before := c.snapshot(t)
			if len(before.Capabilities) != 17 {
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
			observed := c.snapshot(t)
			var stored []byte
			err = fixtureOwner.QueryRow("SELECT request_body FROM identity_devices WHERE id=$1", session.DeviceID).Scan(&stored)
			if err != nil || !bytes.Equal(stored, original) || observed.Version != before.Version || observed.Hash != before.Hash {
				t.Fatal("original enrollment or independently approved head changed", err)
			}
		})
	}
}
