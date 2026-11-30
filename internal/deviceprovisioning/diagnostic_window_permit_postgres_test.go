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
	"testing"
	"time"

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
}
