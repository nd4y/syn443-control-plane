//go:build postgres

package deviceprovisioning

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
)

func TestDiagnosticApprovalReverifiesOriginalScopeWithoutChangingPublishedPolicy(t *testing.T) {
	for _, scenario := range []string{"requested", "creator ACL revoked", "canceled", "replaced binding", "changed request", "expired"} {
		t.Run(scenario, func(t *testing.T) {
			n, c, _, worker := layerPublisherFixture(t)
			configKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			worker.Key, worker.KeyID = configKey, "synthetic-config-root"
			worker.Roots = map[string]*ecdsa.PublicKey{worker.KeyID: &configKey.PublicKey}
			ctx := context.Background()
			device := n.target.Device
			grantUntil := n.f.now.Add(time.Hour)
			requireWindowGrant(t, n, diagnosticWindowCreate, device, grantUntil)
			requireWindowGrant(t, n, diagnosticWindowCancel, device, grantUntil)
			call := func(action, operation string, payload any) any {
				t.Helper()
				raw, token, proof := configurationCall(t, n, c, action, identity.Hash([]byte(operation)), payload)
				value, err := c.Dispatch(ctx, token, proof, raw, n.f.now)
				if err != nil {
					t.Fatal(err)
				}
				return value
			}
			var currentPolicy, afterPolicy []byte
			var revision, refresh, afterRevision, afterRefresh int64
			if err = fixtureOwner.QueryRow(`SELECT publication,revision,refresh_after FROM identity_devices WHERE id=$1`, device).
				Scan(&currentPolicy, &revision, &refresh); err != nil || len(currentPolicy) == 0 {
				t.Fatal("ordinary policy fixture is unavailable", err)
			}
			window := call(diagnosticWindowCreate, "original authorization", map[string]any{"id": device, "ttlSeconds": 60}).(DiagnosticWindow)
			if window.State != "requested" {
				t.Fatal("window missing after authorized create")
			}
			var readReceipt []byte
			if readErr := fixtureControl.QueryRow(`SELECT receipt FROM managed_diagnostic_window_admissions WHERE window_id=$1`, window.WindowID).Scan(&readReceipt); readErr == nil {
				t.Fatal("control API can read back original administrative proof")
			}
			var readable int
			if readErr := fixtureDevice.QueryRow(`SELECT count(*) FROM diagnostic_window_approval_candidates($1,$2)`,
				n.f.now.Add(time.Second).UnixMilli(), window.WindowID).Scan(&readable); readErr == nil {
				t.Fatal("enrollment API acquired privileged approval candidate access")
			}
			at := n.f.now.Add(2 * time.Second)
			switch scenario {
			case "creator ACL revoked":
				_, err = fixtureOwner.Exec(`DELETE FROM catalog_acl WHERE actor=$1 AND action=$2 AND target_id=$3`,
					n.actor.ID, diagnosticWindowCreate, device)
			case "canceled":
				call(diagnosticWindowCancel, "original cancellation", map[string]any{"id": device, "windowId": window.WindowID})
			case "replaced binding":
				_, err = fixtureOwner.Exec(`UPDATE identity_accounts SET grant_hash=$2 WHERE owner=$1`, n.target.Owner, identity.Hash([]byte("replacement synthetic binding")))
			case "changed request":
				_, err = fixtureOwner.Exec(`UPDATE managed_diagnostic_windows SET ttl_seconds=61 WHERE id=$1`, window.WindowID)
			case "expired":
				at = n.f.now.Add(61 * time.Second)
			}
			if err != nil {
				t.Fatal(err)
			}
			if err = worker.RunDiagnosticApprovalOnce(ctx, at); err != nil {
				t.Fatal(err)
			}
			var signed string
			var count int
			if err = fixtureOwner.QueryRow(`SELECT count(*) FROM managed_diagnostic_window_approvals`).Scan(&count); err != nil {
				t.Fatal(err)
			}
			if scenario == "requested" {
				if count != 1 {
					t.Fatal("approved request did not enter the isolated stage")
				}
				if err = fixtureOwner.QueryRow(`SELECT approval FROM managed_diagnostic_window_approvals WHERE window_id=$1`, window.WindowID).Scan(&signed); err != nil {
					t.Fatal(err)
				}
				later := at.Add(time.Second)
				approved, err := policy.VerifyDiagnosticApproval(signed, worker.Roots, later)
				if err != nil || approved.TargetDevice != device || approved.WindowID != window.WindowID ||
					approved.RequestedBy != n.actor.ID || approved.RequestedAtMs != window.RequestedAtMs ||
					approved.ExpiresAtMs != window.ExpiresAtMs {
					t.Fatal("configuration-key approval substituted original scope", err)
				}
				if _, err = policy.VerifyDiagnosticApproval(signed, map[string]*ecdsa.PublicKey{worker.KeyID: &n.f.key.PublicKey}, later); err == nil {
					t.Fatal("wrong signing key accepted")
				}
				if err = worker.RunDiagnosticApprovalOnce(ctx, later); err != nil {
					t.Fatal(err)
				}
				var retried string
				if err = fixtureOwner.QueryRow(`SELECT approval FROM managed_diagnostic_window_approvals WHERE window_id=$1`, window.WindowID).
					Scan(&retried); err != nil || retried != signed {
					t.Fatal("repeat changed the committed approval", err)
				}
			} else if count != 0 {
				t.Fatal("invalid authority created an approval", scenario)
			}
			if scenario == "requested" || scenario == "expired" {
				if err = fixtureOwner.QueryRow(`SELECT count(*) FROM managed_diagnostic_window_admissions`).Scan(&count); err != nil || count != 0 {
					t.Fatal("original sealed receipt persisted after processing or expiry", err)
				}
			}
			if err = fixtureOwner.QueryRow(`SELECT publication,revision,refresh_after FROM identity_devices WHERE id=$1`, device).
				Scan(&afterPolicy, &afterRevision, &afterRefresh); err != nil || revision != afterRevision ||
				refresh != afterRefresh || !bytes.Equal(currentPolicy, afterPolicy) {
				t.Fatal("diagnostic approval changed ordinary VPN policy", err)
			}
		})
	}
}
