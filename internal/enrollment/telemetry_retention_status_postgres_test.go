//go:build postgres

package enrollment

import (
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/telemetry"
)

func TestSQLPackagedTelemetryRetentionStatusUsesOnlyClosedReadAuthority(t *testing.T) {
	now, fresh := seedRetentionRows(t, 1)
	hour := now.UTC().Truncate(time.Hour)
	var device string
	if err := fixtureOwner.QueryRow(`SELECT device FROM public.identity_telemetry_events WHERE event_id=$1`, fresh).Scan(&device); err != nil {
		t.Fatal("read synthetic device", err)
	}
	execSQL := func(query string, args ...any) {
		t.Helper()
		if _, err := fixtureOwner.Exec(query, args...); err != nil {
			t.Fatal("set up synthetic retention fixture", err)
		}
	}
	execSQL(`TRUNCATE public.identity_telemetry_hourly`)
	execSQL(`DELETE FROM public.identity_telemetry_windows WHERE device=$1`, device)
	execSQL(`INSERT INTO public.identity_telemetry_windows(device, period, used) VALUES($1,$2,1)`,
		device, now.Add(-47*time.Hour).Unix())
	execSQL(`INSERT INTO public.identity_telemetry_hourly(hour_start_ms,kind,code,mode,events,timed,duration_total_ms)
		VALUES($1,'vpn','online','wifi',1,0,0)`, hour.Add(-telemetry.SummaryRetention+2*time.Hour).UnixMilli())

	const statusRole = "syn443_telemetry_retention_status"
	password := random()
	var statement string
	if err := fixtureOwner.QueryRow(`SELECT format('CREATE ROLE %I LOGIN NOINHERIT NOBYPASSRLS PASSWORD %L',$1::text,$2::text)`,
		statusRole, password).Scan(&statement); err != nil {
		t.Fatal("prepare synthetic status login", err)
	}
	execSQL(statement)
	t.Cleanup(func() {
		_, err := fixtureOwner.Exec(`DROP FUNCTION IF EXISTS public.telemetry_retention_status(text);
			REVOKE USAGE ON SCHEMA public FROM syn443_telemetry_retention_status;
			REVOKE SELECT (received_at_ms) ON public.identity_telemetry_events FROM syn443_telemetry_retention_status;
			REVOKE ALL ON public.identity_telemetry_events FROM syn443_telemetry_retention_status;
			REVOKE DELETE ON public.identity_telemetry_windows FROM PUBLIC;
			DROP ROLE syn443_telemetry_retention_status`)
		if err != nil {
			t.Error("clean synthetic retention status authorization", err)
		}
	})
	uri, err := url.Parse(os.Getenv("SYN443_TEST_DATABASE"))
	if err != nil || uri.User == nil || uri.Hostname() != "127.0.0.1" || os.Getenv("PGPASSWORD") == "" {
		t.Fatal("disposable PostgreSQL fixture required")
	}
	ownerURI := *uri
	ownerURI.User = url.UserPassword(uri.User.Username(), os.Getenv("PGPASSWORD"))
	uri.User = url.UserPassword(statusRole, password)
	database := erasureDatabase(t)
	dir := t.TempDir()
	ownerConfig, statusFile := filepath.Join(dir, "owner.json"), filepath.Join(dir, "status-dsn")
	restrictedConfig := filepath.Join(dir, "restricted.json")
	syntheticKey := base64.StdEncoding.EncodeToString(make([]byte, 32))
	privateJSON(t, ownerConfig, Config{Database: ownerURI.String(), EncryptionKey: syntheticKey})
	privateJSON(t, restrictedConfig, Config{Database: fixtureTelemetryRetentionDSN, EncryptionKey: syntheticKey})
	if err := os.WriteFile(statusFile, []byte(uri.String()), 0600); err != nil {
		t.Fatal(err)
	}
	run := func(command, database string, env []string, wantSuccess bool) []byte {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), filepath.Join(os.Getenv("SYN443_TEST_BINARY_DIR"), "enrollment-admin"), command, database)
		cmd.Env = env
		raw, err := cmd.CombinedOutput()
		if (err == nil) != wantSuccess || !wantSuccess && string(raw) != "enrollment_admin_failed\n" {
			t.Fatalf("%s did not return the expected result", command)
		}
		return raw
	}
	statusEnv := []string{"SYN443_TELEMETRY_RETENTION_STATUS_DSN_FILE=" + statusFile}
	ownerEnv := []string{"SYN443_ENROLLMENT_CONFIG=" + ownerConfig}
	run("telemetry-retention-status", database, statusEnv, false)
	run("telemetry-retention-status-migrate", "another_database", ownerEnv, false)
	run("telemetry-retention-status-migrate", database, []string{"SYN443_ENROLLMENT_CONFIG=" + restrictedConfig}, false)
	run("telemetry-retention-status-migrate", database, ownerEnv, true)
	run("telemetry-retention-status-migrate", database, ownerEnv, true)
	run("telemetry-retention-status", "another_database", statusEnv, false)

	statusDB, err := sql.Open("pgx", uri.String())
	if err != nil {
		t.Fatal("open synthetic read-only status connection", err)
	}
	defer statusDB.Close()
	for _, query := range []string{
		`SELECT received_at_ms FROM public.identity_telemetry_events`,
		`SELECT device FROM public.identity_telemetry_windows`,
		`SELECT hour_start_ms FROM public.identity_telemetry_hourly`,
		`DELETE FROM public.identity_telemetry_events WHERE false`,
		`SELECT * FROM public.telemetry_retention_status('another_database')`,
	} {
		if _, err := statusDB.Exec(query); err == nil {
			t.Fatal("status role exceeded its closed read authority")
		}
	}
	if _, err := fixtureTelemetryRetention.Exec(`SELECT * FROM public.telemetry_retention_status(current_database()::text)`); err == nil {
		t.Fatal("retention worker can invoke the separate inspection authority")
	}
	execSQL(`GRANT EXECUTE ON FUNCTION public.telemetry_retention_status(text) TO syn443_telemetry_retention`)
	if _, err := fixtureTelemetryRetention.Exec(`SELECT * FROM public.telemetry_retention_status(current_database()::text)`); err == nil {
		t.Fatal("broadened execute privilege bypassed the fixed inspection login")
	}
	execSQL(`REVOKE EXECUTE ON FUNCTION public.telemetry_retention_status(text) FROM syn443_telemetry_retention`)

	requireStatus := func(detail, quota, aggregates bool) {
		t.Helper()
		raw := run("telemetry-retention-status", database, statusEnv, true)
		var fields map[string]json.RawMessage
		var status telemetry.RetentionStatus
		if json.Unmarshal(raw, &fields) != nil || json.Unmarshal(raw, &status) != nil ||
			len(fields) != 4 || len(fields["detailExpired"]) == 0 || len(fields["quotaExpired"]) == 0 ||
			len(fields["aggregatesExpired"]) == 0 || status.ObservedAt.Before(now) || status.ObservedAt.Location() != time.UTC ||
			status.DetailExpired != detail || status.QuotaExpired != quota || status.AggregatesExpired != aggregates {
			t.Fatal("status did not return the closed projection at its expected cutoffs")
		}
	}
	requireStatus(true, false, false)
	execSQL(`INSERT INTO public.identity_telemetry_windows(device, period, used) VALUES($1,$2,1)`,
		device, now.Add(-49*time.Hour).Unix())
	requireStatus(true, true, false)
	execSQL(`INSERT INTO public.identity_telemetry_hourly(hour_start_ms,kind,code,mode,events,timed,duration_total_ms)
		VALUES($1,'vpn','online','wifi',1,0,0)`, hour.Add(-telemetry.SummaryRetention-time.Hour).UnixMilli())
	requireStatus(true, true, true)
	execSQL(`GRANT SELECT (received_at_ms) ON public.identity_telemetry_events TO syn443_telemetry_retention_status`)
	run("telemetry-retention-status", database, statusEnv, false)
	execSQL(`REVOKE SELECT (received_at_ms) ON public.identity_telemetry_events FROM syn443_telemetry_retention_status`)
	execSQL(`GRANT DELETE ON public.identity_telemetry_windows TO PUBLIC`)
	run("telemetry-retention-status", database, statusEnv, false)
	execSQL(`REVOKE DELETE ON public.identity_telemetry_windows FROM PUBLIC`)
	var serverVersion int
	if err := fixtureOwner.QueryRow(`SELECT current_setting('server_version_num')::integer`).Scan(&serverVersion); err != nil {
		t.Fatal("read test PostgreSQL version", err)
	}
	if serverVersion >= 170000 {
		execSQL(`GRANT MAINTAIN ON public.identity_telemetry_events TO syn443_telemetry_retention_status`)
		run("telemetry-retention-status", database, statusEnv, false)
		execSQL(`REVOKE MAINTAIN ON public.identity_telemetry_events FROM syn443_telemetry_retention_status`)
		t.Log("retention status rejected a PostgreSQL MAINTAIN grant")
	}
	requireStatus(true, true, true)
	_, pruned, err := telemetry.PruneExpired(t.Context(), fixtureTelemetryRetention, time.Time{})
	if err != nil || pruned != (telemetry.Pruned{Events: 1, Windows: 1, Summaries: 1}) {
		t.Fatalf("readback modified rows or disagreed with pruning: %+v, %v", pruned, err)
	}
	requireStatus(false, false, false)
}
