//go:build postgres

package enrollment

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func restoreAdminConfig(t *testing.T, dsn string, encryption []byte) string {
	t.Helper()
	uri, err := url.Parse(dsn)
	if err != nil || uri.Hostname() != "127.0.0.1" || uri.User == nil {
		t.Fatal("disposable restore fixture required")
	}
	uri.Path = "/" + restoreDatabase
	options := uri.Query()
	options.Set("default_transaction_isolation", "serializable")
	uri.RawQuery = options.Encode()
	if _, ok := uri.User.Password(); !ok {
		uri.User = url.UserPassword(uri.User.Username(), os.Getenv("PGPASSWORD"))
	}
	config := filepath.Join(t.TempDir(), "recovery.json")
	privateJSON(t, config, Config{Database: uri.String(), EncryptionKey: base64.StdEncoding.EncodeToString(encryption)})
	return config
}

func TestRestoredDeviceSessionsRequireFreshLoginAndReplayRetainsNewFamily(t *testing.T) {
	f := newFixture(t, 2)
	k := key(t)
	old, enrollmentRequest, _ := f.register(t, k)
	if err := f.publisher().RunOnce(t.Context(), f.now); err != nil {
		t.Fatal(err)
	}
	secondKey := key(t)
	second, _, _ := f.register(t, secondKey)
	restored := restoreFixture(t)
	const path = "/v1/device/policy"
	source, _, _ := f.register(t, k)
	expect(t, f.call(t, k, "GET", path, old.AccessToken, old.Nonce, nil), 403)
	expect(t, f.call(t, k, "GET", path, source.AccessToken, source.Nonce, nil), 200)
	var err error
	f.api.Store, err = NewStore(restored, f.encryption)
	if err != nil {
		t.Fatal(err)
	}
	owner := restoreAdminConfig(t, os.Getenv("SYN443_TEST_DATABASE"), f.encryption)
	restricted := restoreAdminConfig(t, fixtureAPIDSN, f.encryption)
	command := func(config, target string) *exec.Cmd {
		cmd := exec.CommandContext(t.Context(), filepath.Join(os.Getenv("SYN443_TEST_BINARY_DIR"), "enrollment-admin"),
			"retire-restored-device-sessions", target, "0aa00000-0000-4000-a000-000000000001")
		cmd.Env = []string{"SYN443_ENROLLMENT_CONFIG=" + config}
		return cmd
	}
	for _, invalid := range []*exec.Cmd{command(owner, "other_database"), command(restricted, restoreDatabase)} {
		if raw, err := invalid.CombinedOutput(); err == nil || string(raw) != "enrollment_admin_failed\n" {
			t.Fatal("wrong target or restricted role was accepted or exposed details")
		}
	}
	before := f.call(t, k, "GET", path, old.AccessToken, old.Nonce, nil)
	expect(t, before, 200)
	// One restore operation may be submitted again while its first response is pending.
	firstRun, duplicate := command(owner, restoreDatabase), command(owner, restoreDatabase)
	var firstOut bytes.Buffer
	firstRun.Stdout = &firstOut
	if err := firstRun.Start(); err != nil {
		t.Fatal("owner process could not start")
	}
	duplicateOut, duplicateErr := duplicate.Output()
	firstErr := firstRun.Wait()
	const expected = "{\"retiredDeviceSessions\":2}\n"
	if firstErr != nil || duplicateErr != nil || firstOut.String() != expected || string(duplicateOut) != expected {
		t.Fatal("duplicate owner commands did not return the same committed count")
	}
	expect(t, f.call(t, k, "GET", path, old.AccessToken, old.Nonce, nil), 403)
	expect(t, f.call(t, secondKey, "GET", path, second.AccessToken, second.Nonce, nil), 403)
	body, _ := json.Marshal(map[string]string{"requestId": random()})
	expect(t, f.call(t, k, "POST", "/v1/device/session/refresh", old.RefreshToken, old.Nonce, body), 403)
	changedEnrollment(t, f, k, enrollmentRequest, 409)
	replacement, _, _ := f.register(t, k)
	if replacement.DeviceID != old.DeviceID || replacement.AccessToken == old.AccessToken || replacement.RefreshToken == old.RefreshToken {
		t.Fatal("fresh same-key sign-in changed the binding or retained the previous session")
	}
	if raw, err := command(owner, restoreDatabase).Output(); err != nil || string(raw) != expected {
		t.Fatal("committed recovery operation could not be replayed")
	}
	after := f.call(t, k, "GET", path, replacement.AccessToken, replacement.Nonce, nil)
	expect(t, after, 200)
	if !bytes.Equal(after.Body.Bytes(), before.Body.Bytes()) {
		t.Fatal("approved signed policy changed across recovery")
	}
	f.api.Store = f.store
	expect(t, f.call(t, k, "GET", path, source.AccessToken, source.Nonce, nil), 200)
}
