package telemetry

import (
	"encoding/json"
	"testing"
)

func TestTelemetryComparisonKeepsSeparateModesAndUnknownMeasurements(t *testing.T) {
	var zero int64
	positive := int64(920)
	before := HourReport{SchemaVersion: 1, HourStartMS: 3600000, Available: true, Rows: []hourRow{
		{Kind: "probe", Code: "ok", Mode: "wifi", Events: 7, Timed: 6, DurationP95MS: &positive},
		{Kind: "probe", Code: "ok", Mode: "cellular", Events: 2},
		{Kind: "probe", Code: "ok", Mode: "home_wifi", Events: 1, Timed: 1},
		{Kind: "vpn", Code: "off", Mode: "wifi", Events: 2},
	}}
	after := HourReport{SchemaVersion: 1, HourStartMS: 10800000, Available: true, Rows: []hourRow{
		{Kind: "probe", Code: "ok", Mode: "home_wifi", Events: 1, Timed: 1, DurationP95MS: &zero},
		{Kind: "probe", Code: "ok", Mode: "wifi", Events: 5, Timed: 3, DurationP95MS: &zero},
		{Kind: "probe", Code: "tls_failure", Mode: "wifi", Events: 4},
	}}
	out := compareReports(before, after)
	if out.SchemaVersion != 1 || !out.BaselineAvailable || !out.CurrentAvailable ||
		out.BaselineStartMS != before.HourStartMS || out.CurrentStartMS != after.HourStartMS || len(out.Rows) != 5 {
		t.Fatal("missing hours or merged unrelated buckets")
	}
	a, b, c, d, e := out.Rows[0], out.Rows[1], out.Rows[2], out.Rows[3], out.Rows[4]
	if a.Mode != "cellular" || a.Baseline == nil || a.Current != nil ||
		d.Code != "tls_failure" || d.Baseline != nil || d.Current == nil ||
		e.Kind != "vpn" || e.Baseline == nil || e.Current != nil {
		t.Fatal("groups were misordered or filled in")
	}
	for _, row := range []comparisonRow{a, d, e} {
		if row.EventDelta != nil || row.P95DeltaMS != nil {
			t.Fatal("a missing group yielded a delta")
		}
	}
	if b.Mode != "home_wifi" || b.EventDelta == nil || *b.EventDelta != 0 || b.P95DeltaMS != nil {
		t.Fatal("a legacy aggregate must keep a null percentile delta")
	}
	if c.Mode != "wifi" || c.EventDelta == nil || *c.EventDelta != -2 || c.P95DeltaMS == nil ||
		*c.P95DeltaMS != -920 || c.Current == nil || c.Current.Timed != 3 || c.Baseline == nil || c.Baseline.Timed != 6 {
		t.Fatal("lost coverage, real zero latency or signed deltas")
	}
	for range 10 {
		got, err := json.Marshal(compareReports(before, after))
		want, _ := json.Marshal(out)
		if err != nil || string(got) != string(want) {
			t.Fatal("comparison output is not deterministic")
		}
	}
}

func TestTelemetryComparisonEmptyHoursAreNotHealthy(t *testing.T) {
	hour := HourReport{HourStartMS: 3600000}
	later := HourReport{HourStartMS: 7200000}
	raw, err := json.Marshal(compareReports(hour, later))
	if err != nil || string(raw) != `{"schemaVersion":1,"baselineStartMs":3600000,"currentStartMs":7200000,"baselineAvailable":false,"currentAvailable":false,"rows":[]}` {
		t.Fatal("empty observation must stay unavailable with a stable empty array")
	}
}
