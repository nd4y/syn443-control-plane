package telemetry

import (
	"context"
	"database/sql"
	_ "embed"
	"time"
)

//go:embed retention-status.sql
var RetentionStatusSchema string

type RetentionStatus struct {
	ObservedAt        time.Time `json:"observedAt"`
	DetailExpired     bool      `json:"detailExpired"`
	QuotaExpired      bool      `json:"quotaExpired"`
	AggregatesExpired bool      `json:"aggregatesExpired"`
}

func ReadRetentionStatus(ctx context.Context, db *sql.DB, database string) (RetentionStatus, error) {
	if ctx == nil || db == nil || database == "" {
		return RetentionStatus{}, ErrUnavailable
	}
	var status RetentionStatus
	err := db.QueryRowContext(ctx, `SELECT observed_at,detail_expired,quota_expired,aggregates_expired
		FROM public.telemetry_retention_status($1)`, database).
		Scan(&status.ObservedAt, &status.DetailExpired, &status.QuotaExpired, &status.AggregatesExpired)
	if err != nil {
		return RetentionStatus{}, ErrUnavailable
	}
	status.ObservedAt = status.ObservedAt.UTC()
	return status, nil
}
