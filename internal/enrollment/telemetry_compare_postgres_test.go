//go:build postgres

package enrollment

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/telemetry"
)

func TestTelemetryComparisonReaderProcessAndMissingHours(t *testing.T) {
	ctx := t.Context()
	var now time.Time
	if err := fixtureOwner.QueryRowContext(ctx, "SELECT statement_timestamp()").Scan(&now); err != nil {
		t.Fatal(err)
	}
	base := now.UTC().Truncate(time.Hour).Add(-28 * 24 * time.Hour)
	current := base.Add(24 * time.Hour)
	missing := current.Add(time.Hour)
	if _, err := fixtureOwner.ExecContext(ctx, `INSERT INTO identity_telemetry_hourly
 (hour_start_ms,kind,code,mode,events,timed,duration_total_ms,duration_p95_ms) VALUES
 ($1,'probe','ok','wifi',5,2,80,70),
 ($1,'probe','tls_failure','wifi',1,0,0,NULL),
 ($2,'probe','ok','wifi',8,3,200,150),
 ($2,'probe','ok','home_wifi',1,1,50,NULL)`, base.UnixMilli(), current.UnixMilli()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := fixtureOwner.Exec("DELETE FROM identity_telemetry_hourly WHERE hour_start_ms IN ($1,$2)", base.UnixMilli(), current.UnixMilli()); err != nil {
			t.Error(err)
		}
	})
	compare := func(first, last time.Time) telemetry.HourComparison {
		t.Helper()
		out, err := telemetry.CompareHours(ctx, fixtureTelemetryReader, first, last, now)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	out := compare(base, current)
	if !out.BaselineAvailable || !out.CurrentAvailable || len(out.Rows) != 3 ||
		out.Rows[0].Mode != "home_wifi" || out.Rows[0].Baseline != nil || out.Rows[0].P95DeltaMS != nil ||
		out.Rows[2].Code != "tls_failure" || out.Rows[2].Current != nil || out.Rows[2].EventDelta != nil {
		t.Fatal("one-sided groups did not retain unknowns")
	}
	row := out.Rows[1]
	if row.Mode != "wifi" || row.Baseline == nil || row.Current == nil || row.Baseline.Timed != 2 ||
		row.Current.Timed != 3 || row.EventDelta == nil || *row.EventDelta != 3 || row.P95DeltaMS == nil || *row.P95DeltaMS != 80 {
		t.Fatal("unmatched measurements or deltas")
	}
	unavailable := compare(current, missing)
	if !unavailable.BaselineAvailable || unavailable.CurrentAvailable || len(unavailable.Rows) != 2 ||
		unavailable.Rows[0].Current != nil || unavailable.Rows[1].P95DeltaMS != nil {
		t.Fatal("missing hour counted as successful")
	}
	for _, pair := range [][2]time.Time{
		{base, base}, {current, base}, {base.Add(time.Second), current}, {base, current.Add(time.Millisecond)},
		{base, now.UTC().Truncate(time.Hour)}, {now.UTC().Truncate(time.Hour).Add(-telemetry.SummaryRetention - time.Hour), current},
	} {
		result, err := telemetry.CompareHours(ctx, fixtureTelemetryReader, pair[0], pair[1], now)
		if err != telemetry.ErrInvalid || result.Rows != nil {
			t.Fatal("invalid pair returned data")
		}
	}
	if _, err := telemetry.CompareHours(ctx, fixtureAnalysis, base, current, now); err != telemetry.ErrUnavailable {
		t.Fatal("analysis writer read the comparison")
	}
	if _, err := telemetry.CompareHours(ctx, fixtureTelemetryReader, base, current, now.Add(4*time.Minute)); err != telemetry.ErrUnavailable {
		t.Fatal("excessive clock skew accepted")
	}
	dsn := filepath.Join(t.TempDir(), "reader.dsn")
	if err := os.WriteFile(dsn, []byte(fixtureTelemetryReaderDSN), 0600); err != nil {
		t.Fatal("create comparison reader file")
	}
	run := func() ([]byte, error) {
		t.Helper()
		limit, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		cmd := exec.CommandContext(limit, filepath.Join(os.Getenv("SYN443_TEST_BINARY_DIR"), "enrollment-admin"),
			"telemetry-compare", base.Format(telemetry.HourLayout), current.Format(telemetry.HourLayout))
		cmd.Env = []string{"SYN443_TELEMETRY_READER_DSN_FILE=" + dsn}
		return cmd.CombinedOutput()
	}
	raw, err := run()
	want, marshalErr := json.Marshal(out)
	if err != nil || marshalErr != nil || !bytes.Equal(bytes.TrimSpace(raw), want) {
		t.Fatal("dedicated reader CLI did not emit the complete comparison")
	}
	// Valid baseline followed by a malformed group. Do not emit any first-hour
	// data or raw database error if the second read fails validation.
	if _, err := fixtureOwner.ExecContext(ctx, `UPDATE identity_telemetry_hourly SET code='invalid_bucket'
 WHERE hour_start_ms=$1 AND mode='wifi'`, current.UnixMilli()); err != nil {
		t.Fatal(err)
	}
	raw, err = run()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 1 || string(raw) != "enrollment_admin_failed\n" {
		t.Fatal("partial data or unexpected failure for invalid second hour")
	}
}
