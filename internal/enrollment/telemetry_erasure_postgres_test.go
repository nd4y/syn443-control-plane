//go:build postgres

package enrollment

import (
	"bytes"
	"crypto/ecdsa"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/telemetry"
)

func TestSQLTelemetryErasureIsBoundedAtomicAndExact(t *testing.T) {
	f := newFixture(t, 2)
	f.enableTelemetry(t)
	targetKey, otherKey := key(t), key(t)
	device, _, _ := f.register(t, targetKey)
	other, _, _ := f.register(t, otherKey)
	target := erasureTarget(t, f, targetKey, device)
	sibling := erasureTarget(t, f, otherKey, other)
	database := erasureDatabase(t)
	ctx := t.Context()
	for _, pair := range []struct {
		key     *ecdsa.PrivateKey
		session Session
	}{{targetKey, device}, {otherKey, other}} {
		expect(t, f.call(t, pair.key, http.MethodPost, telemetryPath, pair.session.AccessToken, pair.session.Nonce,
			erasureEventBody(t, f)), http.StatusOK)
	}
	// Rollbacks and batch limits are exercised against actual SQL rows.
	if _, err := fixtureOwner.Exec(`INSERT INTO identity_telemetry_events(device,event_id,session_id,build,policy_revision,algorithm_revision,
			received_at_ms,observed_at_ms,elapsed_ms,network_epoch,kind,code,mode)
		SELECT $1,lpad(n::text,43,'A'),repeat('B',43),51,0,1,$2,$2,0,1,'vpn','online','wifi'
		FROM generate_series(1,1024) n`, device.DeviceID, f.now.UnixMilli()); err != nil {
		t.Fatal(err)
	}
	if _, err := fixtureOwner.Exec(`INSERT INTO identity_telemetry_windows(device,period,used)
		SELECT $1,n,1 FROM generate_series(1,1024) n`, device.DeviceID); err != nil {
		t.Fatal(err)
	}
	for _, binding := range []telemetry.ErasureTarget{target, sibling} {
		if _, err := fixtureOwner.Exec(`INSERT INTO identity_runtime_observations(device,key_thumbprint,sequence,report_hash,build,phase,
			policy_revision,engine_known,engine_active,network,sampled_at_ms,received_at_ms)
		VALUES($1,$2,1,$3,51,'off',0,true,false,'none',$4,$4)`, binding.DeviceID, binding.KeyThumbprint,
			random(), f.now.UnixMilli()); err != nil {
			t.Fatal(err)
		}
	}
	hour := f.now.UnixMilli() / 3600000 * 3600000
	if _, err := fixtureOwner.Exec(`INSERT INTO identity_telemetry_hourly(hour_start_ms,kind,code,mode,events,timed,duration_total_ms)
		VALUES($1,'vpn','fixture_erasure_preserved','wifi',3,0,0) ON CONFLICT DO NOTHING`, hour); err != nil {
		t.Fatal(err)
	}
	first := erasureUUID(t)
	if _, err := telemetry.EraseRevokedDevice(ctx, fixtureOwner, database, first, target); !errors.Is(err, telemetry.ErrErasureDenied) {
		t.Fatal("active target accepted", err)
	}
	stale, err := f.store.Lookup(ctx, device.AccessToken, false)
	if err != nil {
		t.Fatal(err)
	}
	body := erasureEventBody(t, f)
	uri := f.origin + telemetryPath
	rawProof := signed(t, targetKey, http.MethodPost, uri, device.AccessToken, device.Nonce, body, f.now)
	proof, err := identity.RequestProof(rawProof, identity.ProofContext{
		Method: http.MethodPost, URI: uri, Token: device.AccessToken, Nonce: device.Nonce, BodyHash: identity.Hash(body), Now: f.now,
	})
	if err != nil {
		t.Fatal("capture stale in-flight identity", err)
	}
	revokeErasureFixtureDevice(t, f, targetKey, device)
	identityBefore := erasureIdentitySnapshot(t, device.DeviceID)
	for _, attempt := range []struct {
		db       *sql.DB
		database string
		target   telemetry.ErasureTarget
	}{
		{fixtureAPI, database, target},
		{fixtureTelemetryRetention, database, target},
		{fixtureOwner, "wrong_erasure_fixture_db", target},
		{fixtureOwner, database, telemetry.ErasureTarget{DeviceID: target.DeviceID, Owner: target.Owner, KeyThumbprint: sibling.KeyThumbprint}},
		{fixtureOwner, database, telemetry.ErasureTarget{DeviceID: target.DeviceID, Owner: identity.Hash([]byte("foreign owner fixture")), KeyThumbprint: target.KeyThumbprint}},
	} {
		if _, err := telemetry.EraseRevokedDevice(ctx, attempt.db, attempt.database, first, attempt.target); !errors.Is(err, telemetry.ErrErasureDenied) {
			t.Fatal("wrong erasure authority or binding accepted", err)
		}
	}
	if _, err := fixtureOwner.Exec(`ALTER TABLE identity_telemetry_erasures ADD CONSTRAINT fixture_fail_erasure_receipt CHECK(erased_events=0) NOT VALID`); err != nil {
		t.Fatal(err)
	}
	if _, err := telemetry.EraseRevokedDevice(ctx, fixtureOwner, database, first, target); !errors.Is(err, telemetry.ErrUnavailable) {
		t.Fatal("receipt failure did not fail the operation", err)
	}
	var count int
	if err := fixtureOwner.QueryRow(`SELECT count(*) FROM identity_telemetry_erasures WHERE operation=$1`, first).Scan(&count); err != nil || count != 0 {
		t.Fatal("failed erase committed a receipt", err)
	}
	assertErasureCounts(t, device.DeviceID, 1025, 1025, 1)
	if _, err := fixtureOwner.Exec(`ALTER TABLE identity_telemetry_erasures DROP CONSTRAINT fixture_fail_erasure_receipt`); err != nil {
		t.Fatal(err)
	}
	got, err := telemetry.EraseRevokedDevice(ctx, fixtureOwner, database, first, target)
	if err != nil || got != (telemetry.ErasureReceipt{Events: 1024, Windows: 1024, Observations: 1, Remaining: true}) {
		t.Fatal("expected capped atomic batch", got, err)
	}
	// The key and bearer passed lookup before revocation. The resumed
	// operation must still fail at the real insert transaction's locks.
	if _, err := f.store.receiveTelemetry(ctx, stale, device.AccessToken, proof, body, f.now); !errors.Is(err, ErrDenied) {
		t.Fatal("stale in-flight session restored erased data", err)
	}
	assertErasureCounts(t, device.DeviceID, 1, 1, 0)
	assertErasureCounts(t, other.DeviceID, 1, 1, 1)
	revokeErasureFixtureDevice(t, f, otherKey, other)
	if _, err := telemetry.EraseRevokedDevice(ctx, fixtureOwner, database, first, sibling); !errors.Is(err, telemetry.ErrErasureConflict) {
		t.Fatal("operation replay extended to another revoked device", err)
	}
	second, err := telemetry.EraseRevokedDevice(ctx, fixtureOwner, database, erasureUUID(t), target)
	if err != nil || second != (telemetry.ErasureReceipt{Events: 1, Windows: 1}) {
		t.Fatal("remaining batch was not erased", second, err)
	}
	replay, err := telemetry.EraseRevokedDevice(ctx, fixtureOwner, database, first, target)
	if err != nil || replay != got {
		t.Fatal("lost response was not exactly replayed", replay, err)
	}
	if _, err := fixtureOwner.Exec(`UPDATE identity_telemetry_erasures SET erased_events=0 WHERE operation=$1`, first); err == nil {
		t.Fatal("erasure audit receipt can be rewritten")
	}
	if _, err := fixtureAPI.Exec(`SELECT * FROM identity_telemetry_erasures`); err == nil {
		t.Fatal("runtime identity API can see owner audit receipts")
	}
	if err := fixtureOwner.QueryRow(`SELECT events FROM identity_telemetry_hourly WHERE hour_start_ms=$1 AND kind='vpn' AND code='fixture_erasure_preserved' AND mode='wifi'`, hour).
		Scan(&count); err != nil || count != 3 || erasureIdentitySnapshot(t, device.DeviceID) != identityBefore {
		t.Fatal("erasure changed stored aggregate or device identity history", err)
	}
	assertErasureCounts(t, device.DeviceID, 0, 0, 0)
	assertErasureCounts(t, other.DeviceID, 1, 1, 1)
}

func TestSQLPackagedTelemetryErasureRequiresPrivateExactFiles(t *testing.T) {
	f := newFixture(t, 1)
	f.enableTelemetry(t)
	deviceKey := key(t)
	device, _, _ := f.register(t, deviceKey)
	expect(t, f.call(t, deviceKey, http.MethodPost, telemetryPath, device.AccessToken, device.Nonce, erasureEventBody(t, f)), http.StatusOK)
	revokeErasureFixtureDevice(t, f, deviceKey, device)
	target := erasureTarget(t, f, deviceKey, device)
	dir := t.TempDir()
	targetFile, dsnFile := filepath.Join(dir, "target.json"), filepath.Join(dir, "owner-database")
	privateJSON(t, targetFile, target)
	dsn, err := url.Parse(os.Getenv("SYN443_TEST_DATABASE"))
	if err != nil || dsn.User == nil || os.Getenv("PGPASSWORD") == "" {
		t.Fatal("expected disposable database credentials from the fixture")
	}
	dsn.User = url.UserPassword(dsn.User.Username(), os.Getenv("PGPASSWORD"))
	if err := os.WriteFile(dsnFile, []byte(dsn.String()), 0600); err != nil {
		t.Fatal(err)
	}
	database, batch := erasureDatabase(t), erasureUUID(t)
	run := func(database string) ([]byte, error) {
		cmd := exec.CommandContext(t.Context(), filepath.Join(os.Getenv("SYN443_TEST_BINARY_DIR"), "enrollment-admin"),
			"erase-device-telemetry", database, batch)
		cmd.Env = []string{"SYN443_TELEMETRY_ERASURE_TARGET_FILE=" + targetFile, "SYN443_TELEMETRY_ERASURE_DSN_FILE=" + dsnFile}
		return cmd.Output()
	}
	if stdout, err := run("wrong_erasure_fixture_db"); err == nil || len(stdout) != 0 {
		t.Fatal("command accepted a different database")
	}
	if err := os.Chmod(targetFile, 0644); err != nil {
		t.Fatal(err)
	}
	if stdout, err := run(database); err == nil || len(stdout) != 0 {
		t.Fatal("command accepted a broadly readable target")
	}
	if err := os.Chmod(targetFile, 0600); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		stdout, err := run(database)
		expected := "{\"events\":1,\"windows\":1,\"observations\":0,\"remaining\":false}\n"
		if err != nil || !bytes.Equal(stdout, []byte(expected)) || strings.Contains(string(stdout), target.DeviceID) {
			t.Fatal("packaged command did not emit its exact count-only receipt", err)
		}
	}
	assertErasureCounts(t, device.DeviceID, 0, 0, 0)
}

func erasureTarget(t *testing.T, f *fixture, key *ecdsa.PrivateKey, session Session) telemetry.ErasureTarget {
	t.Helper()
	thumb, err := identity.PublicJWK(&key.PublicKey).Thumbprint()
	if err != nil {
		t.Fatal(err)
	}
	return telemetry.ErasureTarget{DeviceID: session.DeviceID, Owner: Owner(f.grant.Issuer, f.grant.Subject), KeyThumbprint: thumb}
}

func erasureDatabase(t *testing.T) string {
	t.Helper()
	var database string
	if err := fixtureOwner.QueryRow(`SELECT current_database()`).Scan(&database); err != nil {
		t.Fatal(err)
	}
	return database
}

func erasureUUID(t *testing.T) string {
	t.Helper()
	var id string
	if err := fixtureOwner.QueryRow(`SELECT gen_random_uuid()::text`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

func erasureEventBody(t *testing.T, f *fixture) []byte {
	t.Helper()
	batch := telemetry.Batch{SchemaVersion: 1, Session: random(), Build: 51, AlgorithmRevision: 1,
		Events: []telemetry.Event{{ID: random(), AtMS: f.now.UnixMilli(), NetworkEpoch: 1, Kind: "vpn", Code: "online", Mode: "wifi"}}}
	raw, err := json.Marshal(batch)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func revokeErasureFixtureDevice(t *testing.T, f *fixture, key *ecdsa.PrivateKey, session Session) {
	t.Helper()
	raw, err := json.Marshal(map[string]string{"requestId": random()})
	if err != nil {
		t.Fatal(err)
	}
	expect(t, f.call(t, key, http.MethodPost, "/v1/device/revoke", session.AccessToken, session.Nonce, raw), http.StatusNoContent)
}

func assertErasureCounts(t *testing.T, device string, wantEvents, wantWindows, wantObservations int) {
	t.Helper()
	var events, windows, observations int
	if err := fixtureOwner.QueryRow(`SELECT (SELECT count(*) FROM identity_telemetry_events WHERE device=$1),
		(SELECT count(*) FROM identity_telemetry_windows WHERE device=$1),(SELECT count(*) FROM identity_runtime_observations WHERE device=$1)`, device).
		Scan(&events, &windows, &observations); err != nil || events != wantEvents || windows != wantWindows || observations != wantObservations {
		t.Fatalf("unexpected telemetry counts %d/%d/%d: %v", events, windows, observations, err)
	}
}

func erasureIdentitySnapshot(t *testing.T, device string) string {
	t.Helper()
	var snapshot string
	if err := fixtureOwner.QueryRow(`SELECT jsonb_build_array(to_jsonb(d),
		(SELECT jsonb_agg(to_jsonb(s) ORDER BY s.id) FROM identity_sessions s WHERE s.device=d.id),
		(SELECT jsonb_agg(to_jsonb(r) ORDER BY r.request_id) FROM identity_revocations r WHERE r.device=d.id))::text
		FROM identity_devices d WHERE d.id=$1`, device).Scan(&snapshot); err != nil {
		t.Fatal(err)
	}
	return snapshot
}
