package main

import (
	"context"
	"encoding/json"
	"os"
	"time"

	"github.com/jackc/pgx/v5/stdlib"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/telemetry"
)

var comparisonTelemetryDSN = scopedTelemetryDSN{
	fileVariable: "SYN443_TELEMETRY_READER_DSN_FILE",
	role:         "syn443_telemetry_reader",
	unavailable:  telemetry.ErrUnavailable,
}

func runTelemetryCompare(args []string) error {
	if len(args) != 2 {
		return identity.ErrInvalid
	}
	baseline, err := telemetry.ParseHour(args[0])
	if err != nil {
		return identity.ErrInvalid
	}
	current, err := telemetry.ParseHour(args[1])
	if err != nil || !baseline.Before(current) {
		return identity.ErrInvalid
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	config, err := comparisonTelemetryDSN.read(ctx, os.Getenv)
	if err != nil {
		return err
	}
	db := stdlib.OpenDB(*config)
	db.SetMaxOpenConns(1)
	defer db.Close()
	report, err := telemetry.CompareHours(ctx, db, baseline, current, time.Now())
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(report)
}
