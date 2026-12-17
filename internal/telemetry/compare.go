package telemetry

import (
	"cmp"
	"context"
	"database/sql"
	"slices"
	"time"
)

// HourComparison compares two individual, settled UTC buckets. Counts apply
// to events, never to unique devices. A nil sample is an unobserved bucket.
type HourComparison struct {
	SchemaVersion     int             `json:"schemaVersion"`
	BaselineStartMS   int64           `json:"baselineStartMs"`
	CurrentStartMS    int64           `json:"currentStartMs"`
	BaselineAvailable bool            `json:"baselineAvailable"`
	CurrentAvailable  bool            `json:"currentAvailable"`
	Rows              []comparisonRow `json:"rows"`
}

type comparisonSample struct {
	Events        int64  `json:"events"`
	Timed         int64  `json:"timed"`
	DurationP95MS *int64 `json:"durationP95Ms"`
}

type comparisonRow struct {
	Kind       string            `json:"kind"`
	Code       string            `json:"code"`
	Mode       string            `json:"mode"`
	Baseline   *comparisonSample `json:"baseline"`
	Current    *comparisonSample `json:"current"`
	EventDelta *int64            `json:"eventDelta"`
	P95DeltaMS *int64            `json:"p95DeltaMs"`
}

// CompareHours checks the reader and reads both hours on the same snapshot.
// A concurrent refresh or retention job cannot give us a mixed-time report.
func CompareHours(ctx context.Context, db *sql.DB, baseline, current, reference time.Time) (HourComparison, error) {
	if !baseline.Before(current) {
		return HourComparison{}, ErrInvalid
	}
	if db == nil || ctx == nil || ctx.Err() != nil || reference.IsZero() {
		return HourComparison{}, ErrUnavailable
	}
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	if err != nil {
		return HourComparison{}, ErrUnavailable
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, "SET LOCAL search_path TO pg_catalog, public, pg_temp"); err != nil {
		return HourComparison{}, ErrUnavailable
	}
	if err := checkReportRole(ctx, tx); err != nil {
		return HourComparison{}, err
	}
	var now time.Time
	if err := tx.QueryRowContext(ctx, "SELECT transaction_timestamp()").Scan(&now); err != nil ||
		now.Sub(reference).Abs() > 2*time.Minute {
		return HourComparison{}, ErrUnavailable
	}
	before, err := reportHour(ctx, tx, baseline, now)
	if err != nil {
		return HourComparison{}, err
	}
	after, err := reportHour(ctx, tx, current, now)
	if err != nil {
		return HourComparison{}, err
	}
	if ctx.Err() != nil || tx.Commit() != nil {
		return HourComparison{}, ErrUnavailable
	}
	return compareReports(before, after), nil
}

func compareReports(before, after HourReport) HourComparison {
	type key struct{ kind, code, mode string }
	byKey := make(map[key]*comparisonRow)
	for index, report := range []HourReport{before, after} {
		for _, row := range report.Rows {
			k := key{row.Kind, row.Code, row.Mode}
			entry := byKey[k]
			if entry == nil {
				entry = &comparisonRow{Kind: row.Kind, Code: row.Code, Mode: row.Mode}
				byKey[k] = entry
			}
			sample := &comparisonSample{Events: row.Events, Timed: row.Timed, DurationP95MS: row.DurationP95MS}
			if index == 0 {
				entry.Baseline = sample
			} else {
				entry.Current = sample
			}
		}
	}
	out := HourComparison{
		SchemaVersion: 1, BaselineStartMS: before.HourStartMS, CurrentStartMS: after.HourStartMS,
		BaselineAvailable: before.Available, CurrentAvailable: after.Available,
		Rows: make([]comparisonRow, 0, len(byKey)),
	}
	for _, entry := range byKey {
		if a, b := entry.Baseline, entry.Current; a != nil && b != nil {
			delta := b.Events - a.Events
			entry.EventDelta = &delta
			if a.DurationP95MS != nil && b.DurationP95MS != nil {
				deltaMS := *b.DurationP95MS - *a.DurationP95MS
				entry.P95DeltaMS = &deltaMS
			}
		}
		out.Rows = append(out.Rows, *entry)
	}
	slices.SortFunc(out.Rows, func(a, b comparisonRow) int {
		return cmp.Or(cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.Code, b.Code), cmp.Compare(a.Mode, b.Mode))
	})
	return out
}
