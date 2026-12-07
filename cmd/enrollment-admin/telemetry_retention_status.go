package main

import (
	"context"
	"encoding/json"
	"os"
	"time"

	"github.com/jackc/pgx/v5/stdlib"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/telemetry"
)

func installTelemetryRetentionStatus(database string) error {
	config, err := enrollment.ReadConfig(os.Getenv("SYN443_ENROLLMENT_CONFIG"))
	if err != nil {
		return err
	}
	store, err := enrollment.OpenStore(config)
	if err != nil {
		return err
	}
	defer store.DB.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	tx, err := store.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var owner bool
	err = tx.QueryRowContext(ctx, `SELECT EXISTS (
		SELECT 1 FROM pg_catalog.pg_database d
		WHERE d.datname::text=$1 AND d.datname=pg_catalog.current_database()
		  AND current_user=session_user AND pg_catalog.pg_get_userbyid(d.datdba)=current_user
		  AND (SELECT count(*)=3 FROM pg_catalog.pg_class c
		       WHERE c.relnamespace='public'::pg_catalog.regnamespace AND c.relkind='r' AND c.relowner=d.datdba
		       AND c.relname IN ('identity_telemetry_events','identity_telemetry_windows','identity_telemetry_hourly'))
	)`, database).Scan(&owner)
	if err != nil || !owner {
		return identity.ErrInvalid
	}
	if _, err = tx.ExecContext(ctx, telemetry.RetentionStatusSchema); err != nil {
		return err
	}
	return tx.Commit()
}

func runTelemetryRetentionStatus(database string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	source := scopedTelemetryDSN{
		fileVariable: "SYN443_TELEMETRY_RETENTION_STATUS_DSN_FILE",
		role:         "syn443_telemetry_retention_status",
		unavailable:  telemetry.ErrUnavailable,
	}
	config, err := source.read(ctx, os.Getenv)
	if err != nil || config.Database != database {
		return telemetry.ErrUnavailable
	}
	db := stdlib.OpenDB(*config)
	defer db.Close()
	status, err := telemetry.ReadRetentionStatus(ctx, db, database)
	if err != nil || ctx.Err() != nil {
		return telemetry.ErrUnavailable
	}
	return json.NewEncoder(os.Stdout).Encode(status)
}
