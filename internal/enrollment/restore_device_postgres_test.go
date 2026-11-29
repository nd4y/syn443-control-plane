//go:build postgres

package enrollment

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/nd4y/syn443-control-plane/internal/identity"
)

func TestRestoredDeviceRevocationMatchesBindingAndFencesSameKeyEnrollment(t *testing.T) {
	f := newFixture(t, 2)
	targetKey, siblingKey := key(t), key(t)
	old, enrollmentRequest, _ := f.register(t, targetKey)
	sibling, _, _ := f.register(t, siblingKey)
	if err := f.publisher().RunOnce(t.Context(), f.now); err != nil {
		t.Fatal(err)
	}
	requireStatus := func(response *httptest.ResponseRecorder, want int) {
		t.Helper()
		if response.Code != want {
			t.Fatalf("HTTP %d, want %d", response.Code, want)
		}
	}
	const policyPath = "/v1/device/policy"
	oldPolicy := f.call(t, targetKey, http.MethodGet, policyPath, old.AccessToken, old.Nonce, nil)
	siblingPolicy := f.call(t, siblingKey, http.MethodGet, policyPath, sibling.AccessToken, sibling.Nonce, nil)
	requireStatus(oldPolicy, http.StatusOK)
	requireStatus(siblingPolicy, http.StatusOK)

	restored := restoreFixture(t)
	revoke, _ := json.Marshal(map[string]string{"requestId": random()})
	requireStatus(f.call(t, targetKey, http.MethodPost, "/v1/device/revoke", old.AccessToken, old.Nonce, revoke), http.StatusNoContent)
	requireStatus(f.call(t, targetKey, http.MethodGet, policyPath, old.AccessToken, old.Nonce, nil), http.StatusForbidden)

	var err error
	f.api.Store, err = NewStore(restored, f.encryption)
	if err != nil {
		t.Fatal(err)
	}
	requireStatus(f.call(t, targetKey, http.MethodGet, policyPath, old.AccessToken, old.Nonce, nil), http.StatusOK)
	replacement, _, _ := f.register(t, targetKey)
	if replacement.DeviceID != old.DeviceID || replacement.AccessToken == old.AccessToken {
		t.Fatal("same-key sign-in did not preserve the binding and replace the restored session")
	}
	boundPolicy := f.call(t, targetKey, http.MethodGet, policyPath, replacement.AccessToken, replacement.Nonce, nil)
	requireStatus(boundPolicy, http.StatusOK)
	if !bytes.Equal(boundPolicy.Body.Bytes(), oldPolicy.Body.Bytes()) {
		t.Fatal("the original signed policy changed on restored same-key sign-in")
	}

	ownerDatabase := openRestoreDatabase(t, os.Getenv("SYN443_TEST_DATABASE"), restoreDatabase)
	deviceProjection := func() string {
		t.Helper()
		var projection string
		if err := ownerDatabase.QueryRow(`SELECT (to_jsonb(d)-'active')::text FROM public.identity_devices d WHERE id=$1`,
			old.DeviceID).Scan(&projection); err != nil {
			t.Fatal("read restored device projection", err)
		}
		return projection
	}
	before := deviceProjection()
	owner := restoreAdminConfig(t, os.Getenv("SYN443_TEST_DATABASE"), f.encryption)
	restricted := restoreAdminConfig(t, fixtureAPIDSN, f.encryption)
	targetThumbprint, err := identity.PublicJWK(&targetKey.PublicKey).Thumbprint()
	if err != nil {
		t.Fatal(err)
	}
	siblingThumbprint, err := identity.PublicJWK(&siblingKey.PublicKey).Thumbprint()
	if err != nil {
		t.Fatal(err)
	}
	bindingOwner := Owner(f.grant.Issuer, f.grant.Subject)
	runOwner := func(config, database string, input map[string]string, want string, wantSuccess bool) {
		t.Helper()
		path := filepath.Join(t.TempDir(), "withdrawal.json")
		privateJSON(t, path, input)
		cmd := exec.CommandContext(t.Context(), filepath.Join(os.Getenv("SYN443_TEST_BINARY_DIR"), "enrollment-admin"),
			"revoke-restored-device", database)
		cmd.Env = []string{"SYN443_ENROLLMENT_CONFIG=" + config, "SYN443_RESTORE_DEVICE_WITHDRAWAL=" + path}
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		stdout, err := cmd.Output()
		wantBody, wantError := "", ""
		if want != "" {
			wantBody = `{"outcome":"` + want + `"}` + "\n"
		}
		if !wantSuccess {
			wantError = "enrollment_admin_failed\n"
		}
		if (err == nil) != wantSuccess || string(stdout) != wantBody || stderr.String() != wantError {
			t.Fatalf("owner command did not produce the fixed %q outcome and expected exit status", want)
		}
	}
	binding := func(device, owner, thumbprint string) map[string]string {
		return map[string]string{"deviceId": device, "owner": owner, "keyThumbprint": thumbprint}
	}
	target := binding(old.DeviceID, bindingOwner, targetThumbprint)
	absent := binding(identity.Hash([]byte("unregistered fixture device")), bindingOwner, targetThumbprint)
	mismatch := binding(old.DeviceID, bindingOwner, siblingThumbprint)
	runOwner(restricted, restoreDatabase, absent, "", false)
	runOwner(owner, "other_database", target, "", false)
	runOwner(owner, restoreDatabase, absent, "not_found", false)
	runOwner(owner, restoreDatabase, mismatch, "binding_mismatch", false)
	runOwner(owner, restoreDatabase, binding(old.DeviceID, identity.Hash([]byte("different fixture owner")), targetThumbprint),
		"binding_mismatch", false)
	invalid := binding(old.DeviceID, bindingOwner, targetThumbprint)
	invalid["unexpected"] = "fixture"
	runOwner(owner, restoreDatabase, invalid, "", false)

	// Failing the session UPDATE must roll back the preceding binding UPDATE.
	if _, err := ownerDatabase.Exec(`ALTER TABLE public.identity_sessions
		ADD CONSTRAINT fixture_restore_revoke_failure CHECK (active) NOT VALID`); err != nil {
		t.Fatal("install synthetic rollback fence", err)
	}
	runOwner(owner, restoreDatabase, target, "", false)
	requireStatus(f.call(t, targetKey, http.MethodGet, policyPath, replacement.AccessToken, replacement.Nonce, nil), http.StatusOK)
	if _, err := ownerDatabase.Exec(`ALTER TABLE public.identity_sessions DROP CONSTRAINT fixture_restore_revoke_failure`); err != nil {
		t.Fatal("remove synthetic rollback fence", err)
	}
	runOwner(owner, restoreDatabase, target, "revoked", true)
	runOwner(owner, restoreDatabase, target, "already_revoked", true)

	if deviceProjection() != before {
		t.Fatal("revocation altered the original device identity or held policy")
	}
	var activeSessions int
	if err := ownerDatabase.QueryRow(`SELECT count(*) FROM public.identity_sessions WHERE device=$1 AND active`,
		old.DeviceID).Scan(&activeSessions); err != nil || activeSessions != 0 {
		t.Fatal("restored device retained active sessions", err)
	}
	for _, session := range []Session{old, replacement} {
		requireStatus(f.call(t, targetKey, http.MethodGet, policyPath, session.AccessToken, session.Nonce, nil), http.StatusForbidden)
		refresh, _ := json.Marshal(map[string]string{"requestId": random()})
		requireStatus(f.call(t, targetKey, http.MethodPost, "/v1/device/session/refresh", session.RefreshToken, session.Nonce, refresh),
			http.StatusForbidden)
	}
	var request Request
	if identity.Decode(enrollmentRequest, &request, true) != nil {
		t.Fatal("original enrollment shape")
	}
	request.RequestID = random()
	newRequest, _ := json.Marshal(request)
	const enroll = "/v1/devices/enroll"
	freshToken := f.token(targetKey)
	challenge := f.call(t, targetKey, http.MethodPost, enroll, freshToken, "", newRequest)
	requireStatus(challenge, http.StatusUnauthorized)
	requireStatus(f.call(t, targetKey, http.MethodPost, enroll, freshToken, challenge.Header().Get("DPoP-Nonce"), newRequest),
		http.StatusForbidden)
	stillAuthorized := f.call(t, siblingKey, http.MethodGet, policyPath, sibling.AccessToken, sibling.Nonce, nil)
	requireStatus(stillAuthorized, http.StatusOK)
	if !bytes.Equal(stillAuthorized.Body.Bytes(), siblingPolicy.Body.Bytes()) {
		t.Fatal("revocation changed another binding of the same account")
	}
}
