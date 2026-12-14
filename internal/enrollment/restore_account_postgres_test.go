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

func TestRestoredAccountRevocationFencesOnlyOriginalGrantAndItsSessions(t *testing.T) {
	f, first := chatSetup(t)
	siblingKey := key(t)
	sibling, request, _ := f.register(t, siblingKey)
	const otherSubject = "synthetic-neighbor"
	neighbor := chatOther(t, f, otherSubject)
	otherGrant := f.grant
	otherGrant.Subject = otherSubject
	publisher := f.publisher()
	publisher.Grants[neighbor.owner] = otherGrant
	if err := publisher.RunOnce(t.Context(), f.now); err != nil {
		t.Fatal(err)
	}
	restored := restoreFixture(t)
	db := openRestoreDatabase(t, os.Getenv("SYN443_TEST_DATABASE"), restoreDatabase)
	var err error
	f.api.Store, err = NewStore(restored, f.encryption)
	if err != nil {
		t.Fatal(err)
	}
	ownerConfig := restoreAdminConfig(t, os.Getenv("SYN443_TEST_DATABASE"), f.encryption)
	apiConfig := restoreAdminConfig(t, fixtureAPIDSN, f.encryption)
	requireStatus := func(response *httptest.ResponseRecorder, want int) {
		t.Helper()
		if response.Code != want {
			t.Fatalf("HTTP %d, want %d", response.Code, want)
		}
	}
	const path = "/v1/device/policy"
	original := f.call(t, first.key, http.MethodGet, path, first.session.AccessToken, first.session.Nonce, nil)
	requireStatus(original, http.StatusOK)
	outside := f.call(t, neighbor.key, http.MethodGet, path, neighbor.session.AccessToken, neighbor.session.Nonce, nil)
	requireStatus(outside, http.StatusOK)
	run := func(config, database string, binding map[string]string, configured bool, outcome string, success bool) {
		t.Helper()
		file := filepath.Join(t.TempDir(), "account.json")
		privateJSON(t, file, binding)
		cmd := exec.CommandContext(t.Context(), filepath.Join(os.Getenv("SYN443_TEST_BINARY_DIR"), "enrollment-admin"),
			"revoke-restored-account", database)
		cmd.Env = []string{"SYN443_ENROLLMENT_CONFIG=" + config, "SYN443_RESTORE_ACCOUNT_WITHDRAWAL=" + file}
		if configured {
			grants := filepath.Join(t.TempDir(), "grants.json")
			privateJSON(t, grants, []Grant{otherGrant, f.grant})
			cmd.Env = append(cmd.Env, "SYN443_ENROLLMENT_GRANTS="+grants)
		}
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		got, err := cmd.Output()
		want, failure := "", ""
		if outcome != "" {
			want = `{"outcome":"` + outcome + `"}` + "\n"
		}
		if !success {
			failure = "enrollment_admin_failed\n"
		}
		if (err == nil) != success || string(got) != want || stderr.String() != failure {
			t.Fatalf("unexpected restore command result for %q", outcome)
		}
	}
	binding := func(owner, hash string) map[string]string {
		return map[string]string{"owner": owner, "grantHash": hash}
	}
	target := binding(first.owner, f.grant.Hash())
	verify := func(enabled bool, sessions int) {
		t.Helper()
		var active bool
		var hash string
		var devices, count int
		if err := db.QueryRow(`SELECT a.enabled,a.grant_hash,count(DISTINCT d.id),count(s.id) FILTER (WHERE s.active)
            FROM public.identity_accounts a JOIN public.identity_devices d ON d.owner=a.owner
            LEFT JOIN public.identity_sessions s ON s.device=d.id WHERE a.owner=$1 AND d.active AND d.approved
            GROUP BY a.enabled,a.grant_hash`, first.owner).Scan(&active, &hash, &devices, &count); err != nil {
			t.Fatal("read restored account", err)
		}
		if active != enabled || count != sessions || devices != 2 || hash != f.grant.Hash() {
			t.Fatal("unexpected account, binding or session mutation")
		}
	}
	verify(true, 2)
	run(apiConfig, restoreDatabase, target, false, "", false)
	run(ownerConfig, "different_database", target, false, "", false)
	run(ownerConfig, restoreDatabase, target, true, "", false)
	run(ownerConfig, restoreDatabase, binding(identity.Hash([]byte("missing fixture owner")), f.grant.Hash()), false, "not_found", false)
	run(ownerConfig, restoreDatabase, binding(first.owner, otherGrant.Hash()), false, "binding_mismatch", false)

	// Reject a mismatched identity even when the stored grant hash matches.
	if _, err := db.Exec(`UPDATE public.identity_accounts SET subject=$2 WHERE owner=$1`, first.owner, "synthetic-drift"); err != nil {
		t.Fatal(err)
	}
	run(ownerConfig, restoreDatabase, target, false, "binding_mismatch", false)
	if _, err := db.Exec(`UPDATE public.identity_accounts SET subject=$2 WHERE owner=$1`, first.owner, f.grant.Subject); err != nil {
		t.Fatal(err)
	}
	// Web-only grants must use their separate audited management command.
	if _, err := db.Exec(`UPDATE public.identity_accounts SET device_limit=0 WHERE owner=$1`, first.owner); err != nil {
		t.Fatal(err)
	}
	run(ownerConfig, restoreDatabase, target, false, "binding_mismatch", false)
	if _, err := db.Exec(`UPDATE public.identity_accounts SET device_limit=$2 WHERE owner=$1`, first.owner, f.grant.DeviceLimit); err != nil {
		t.Fatal(err)
	}
	// Simulate a late write failure after the account was marked disabled.
	if _, err := db.Exec(`ALTER TABLE public.identity_sessions ADD CONSTRAINT fixture_account_failure CHECK(active) NOT VALID`); err != nil {
		t.Fatal(err)
	}
	run(ownerConfig, restoreDatabase, target, false, "", false)
	verify(true, 2)
	if _, err := db.Exec(`ALTER TABLE public.identity_sessions DROP CONSTRAINT fixture_account_failure`); err != nil {
		t.Fatal(err)
	}
	run(ownerConfig, restoreDatabase, target, false, "revoked", true)
	verify(false, 0)
	run(ownerConfig, restoreDatabase, target, false, "already_revoked", true)
	verify(false, 0)
	requireStatus(f.call(t, first.key, http.MethodGet, path, first.session.AccessToken, first.session.Nonce, nil), http.StatusForbidden)
	requireStatus(f.call(t, siblingKey, http.MethodGet, path, sibling.AccessToken, sibling.Nonce, nil), http.StatusForbidden)
	refresh, _ := json.Marshal(map[string]string{"requestId": random()})
	requireStatus(f.call(t, first.key, http.MethodPost, "/v1/device/session/refresh", first.session.RefreshToken, first.session.Nonce, refresh), http.StatusForbidden)
	requireStatus(f.call(t, siblingKey, http.MethodPost, "/v1/devices/enroll", f.token(siblingKey), "", request), http.StatusForbidden)
	still := f.call(t, neighbor.key, http.MethodGet, path, neighbor.session.AccessToken, neighbor.session.Nonce, nil)
	requireStatus(still, http.StatusOK)
	if !bytes.Equal(still.Body.Bytes(), outside.Body.Bytes()) {
		t.Fatal("the unrelated account's policy changed")
	}

	// Renewed admission is a different grant. Replaying the old withdrawal
	// must leave both the new grant and its fresh session usable.
	renewed := f.grant
	renewed.Until += 600
	if err := Authorize(t.Context(), db, renewed, f.now); err != nil {
		t.Fatal(err)
	}
	requireStatus(f.call(t, siblingKey, http.MethodGet, path, sibling.AccessToken, sibling.Nonce, nil), http.StatusForbidden)
	fresh, _, _ := f.register(t, first.key)
	if fresh.DeviceID != first.session.DeviceID || fresh.AccessToken == first.session.AccessToken {
		t.Fatal("fresh login lost the binding or reused the previous session")
	}
	run(ownerConfig, restoreDatabase, target, false, "binding_mismatch", false)
	newRequest, _ := json.Marshal(map[string]string{"requestId": random()})
	requireStatus(f.call(t, first.key, http.MethodPost, "/v1/device/session/refresh", fresh.RefreshToken, fresh.Nonce, newRequest), http.StatusOK)
}
