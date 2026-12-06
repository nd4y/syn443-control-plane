//go:build postgres

package enrollment

import (
	"bytes"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/nd4y/syn443-control-plane/internal/telemetry"
)

func TestSQLRestoreReplaysRevokedDeviceTelemetryErasureBeforeReadmission(t *testing.T) {
	f := newFixture(t, 2)
	f.enableTelemetry(t)
	targetKey, siblingKey := key(t), key(t)
	target, _, _ := f.register(t, targetKey)
	sibling, _, _ := f.register(t, siblingKey)
	expect(t, f.call(t, targetKey, http.MethodPost, telemetryPath, target.AccessToken, target.Nonce, erasureEventBody(t, f)), http.StatusOK)
	expect(t, f.call(t, siblingKey, http.MethodPost, telemetryPath, sibling.AccessToken, sibling.Nonce, erasureEventBody(t, f)), http.StatusOK)
	if err := f.publisher().RunOnce(t.Context(), f.now); err != nil {
		t.Fatal("publish fixture policies", err)
	}
	observation := runtimeBody(RuntimeObservation{
		Version: 1, Sequence: 1, Build: 51, Phase: "online", PolicyRevision: 1,
		EngineKnown: true, EngineActive: true, Network: "wifi", SampledAtMs: f.now.UnixMilli(),
	})
	expect(t, f.call(t, targetKey, http.MethodPost, runtimeObservationPath, target.AccessToken, target.Nonce, observation), http.StatusNoContent)
	expect(t, f.call(t, siblingKey, http.MethodPost, runtimeObservationPath, sibling.AccessToken, sibling.Nonce, observation), http.StatusNoContent)
	assertErasureCounts(t, target.DeviceID, 1, 1, 1)
	assertErasureCounts(t, sibling.DeviceID, 1, 1, 1)
	const policyPath = "/v1/device/policy"
	siblingPolicy := f.call(t, siblingKey, http.MethodGet, policyPath, sibling.AccessToken, sibling.Nonce, nil)
	expect(t, siblingPolicy, http.StatusOK)

	restoredRuntime := restoreFixture(t)
	binding := erasureTarget(t, f, targetKey, target)
	revokeErasureFixtureDevice(t, f, targetKey, target)
	sourceOperation := erasureUUID(t)
	receipt, err := telemetry.EraseRevokedDevice(t.Context(), fixtureOwner, erasureDatabase(t), sourceOperation, binding)
	if err != nil || receipt != (telemetry.ErasureReceipt{Events: 1, Windows: 1, Observations: 1}) {
		t.Fatalf("unexpected source erasure receipt %+v: %v", receipt, err)
	}
	assertErasureCounts(t, target.DeviceID, 0, 0, 0)
	assertErasureCounts(t, sibling.DeviceID, 1, 1, 1)

	fixtureDSN := os.Getenv("SYN443_TEST_DATABASE")
	restoredOwner := openRestoreDatabase(t, fixtureDSN, restoreDatabase)
	type state struct {
		active                    bool
		sessions, events, windows int
		observations              int
	}
	requireState := func(device string, want state) {
		t.Helper()
		var got state
		err := restoredOwner.QueryRowContext(t.Context(), `SELECT d.active,
			(SELECT count(*) FROM public.identity_sessions WHERE device=d.id AND active),
			(SELECT count(*) FROM public.identity_telemetry_events WHERE device=d.id),
			(SELECT count(*) FROM public.identity_telemetry_windows WHERE device=d.id),
			(SELECT count(*) FROM public.identity_runtime_observations WHERE device=d.id)
			FROM public.identity_devices d WHERE d.id=$1`, device).
			Scan(&got.active, &got.sessions, &got.events, &got.windows, &got.observations)
		if err != nil || got != want {
			t.Fatalf("unexpected restored device state %+v, want %+v: %v", got, want, err)
		}
	}
	intact := state{active: true, sessions: 1, events: 1, windows: 1, observations: 1}
	requireState(target.DeviceID, intact)
	requireState(sibling.DeviceID, intact)
	var sourceReceiptRestored bool
	if err := restoredOwner.QueryRowContext(t.Context(), `SELECT EXISTS(
		SELECT 1 FROM public.identity_telemetry_erasures WHERE operation=$1)`, sourceOperation).
		Scan(&sourceReceiptRestored); err != nil || sourceReceiptRestored {
		t.Fatal("the old backup unexpectedly contained the post-snapshot receipt", err)
	}

	uri, err := url.Parse(fixtureDSN)
	if err != nil || uri.Hostname() != "127.0.0.1" || uri.User == nil || os.Getenv("PGPASSWORD") == "" {
		t.Fatal("disposable restore owner connection is required")
	}
	uri.Path = "/" + restoreDatabase
	uri.User = url.UserPassword(uri.User.Username(), os.Getenv("PGPASSWORD"))
	dir := t.TempDir()
	bindingPath, dsnPath := filepath.Join(dir, "binding.json"), filepath.Join(dir, "owner-database")
	privateJSON(t, bindingPath, binding)
	if err := os.WriteFile(dsnPath, []byte(uri.String()), 0600); err != nil {
		t.Fatal(err)
	}
	mismatch := binding
	mismatch.KeyThumbprint = erasureTarget(t, f, siblingKey, sibling).KeyThumbprint
	mismatchPath := filepath.Join(dir, "mismatch.json")
	privateJSON(t, mismatchPath, mismatch)
	binary := filepath.Join(os.Getenv("SYN443_TEST_BINARY_DIR"), "enrollment-admin")
	run := func(command string, env []string, expected string, wantSuccess bool, args ...string) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), binary, append([]string{command}, args...)...)
		cmd.Env = env
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		stdout, err := cmd.Output()
		expectedError := ""
		if !wantSuccess {
			expectedError = "enrollment_admin_failed\n"
		}
		if (err == nil) != wantSuccess || string(stdout) != expected || stderr.String() != expectedError {
			t.Fatalf("%s did not give the expected status and closed output", command)
		}
	}
	recoveryOperation := erasureUUID(t)
	erase := func(path, expected string, wantSuccess bool) {
		t.Helper()
		run("erase-device-telemetry", []string{
			"SYN443_TELEMETRY_ERASURE_TARGET_FILE=" + path,
			"SYN443_TELEMETRY_ERASURE_DSN_FILE=" + dsnPath,
		}, expected, wantSuccess, restoreDatabase, recoveryOperation)
	}

	// Device traffic stays closed while the owner reconciles the older snapshot.
	erase(bindingPath, "", false)
	requireState(target.DeviceID, intact)
	run("revoke-restored-device", []string{
		"SYN443_ENROLLMENT_CONFIG=" + restoreAdminConfig(t, fixtureDSN, f.encryption),
		"SYN443_RESTORE_DEVICE_WITHDRAWAL=" + bindingPath,
	}, "{\"outcome\":\"revoked\"}\n", true, restoreDatabase)
	revokedWithDetails := state{events: 1, windows: 1, observations: 1}
	requireState(target.DeviceID, revokedWithDetails)
	erase(mismatchPath, "", false)
	requireState(target.DeviceID, revokedWithDetails)
	const expectedReceipt = "{\"events\":1,\"windows\":1,\"observations\":1,\"remaining\":false}\n"
	erase(bindingPath, expectedReceipt, true)
	erase(bindingPath, expectedReceipt, true)
	requireState(target.DeviceID, state{})
	requireState(sibling.DeviceID, intact)

	f.api.Store, err = NewStore(restoredRuntime, f.encryption)
	if err != nil {
		t.Fatal("open restricted restored runtime store", err)
	}
	expect(t, f.call(t, targetKey, http.MethodGet, policyPath, target.AccessToken, target.Nonce, nil), http.StatusForbidden)
	got := f.call(t, siblingKey, http.MethodGet, policyPath, sibling.AccessToken, sibling.Nonce, nil)
	expect(t, got, http.StatusOK)
	if !bytes.Equal(got.Body.Bytes(), siblingPolicy.Body.Bytes()) {
		t.Fatal("recovery changed the sibling's authorized policy")
	}
}
