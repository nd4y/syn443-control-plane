package main

import (
	"context"
	"encoding/json"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/stdlib"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/telemetry"
)

func runTelemetryErasure(database, operation string) error {
	if !validRestoreDatabase(database) || !recoveryOperationID.MatchString(operation) {
		return identity.ErrInvalid
	}
	raw, err := enrollment.PrivateFile(os.Getenv("SYN443_TELEMETRY_ERASURE_TARGET_FILE"), 1024)
	if err != nil {
		return identity.ErrInvalid
	}
	defer clear(raw)
	var target telemetry.ErasureTarget
	if identity.DecodeOperatorDocument(raw, &target) != nil || target.Validate() != nil {
		return identity.ErrInvalid
	}
	dsn, err := enrollment.PrivateFile(os.Getenv("SYN443_TELEMETRY_ERASURE_DSN_FILE"), 8192)
	if err != nil {
		return identity.ErrInvalid
	}
	defer clear(dsn)
	endpoint, err := url.Parse(strings.TrimSpace(string(dsn)))
	if err != nil || endpoint.User == nil || endpoint.User.Username() == "" {
		return identity.ErrInvalid
	}
	// The operator specifies the login; the transaction independently checks
	// actual ownership. Reuse the telemetry workers' explicit verified-TLS DSN.
	config, err := (scopedTelemetryDSN{role: endpoint.User.Username(), unavailable: identity.ErrInvalid}).parse(dsn)
	if err != nil || config.Database != database {
		return identity.ErrInvalid
	}
	db := stdlib.OpenDB(*config)
	defer db.Close()
	db.SetMaxOpenConns(1)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	receipt, err := telemetry.EraseRevokedDevice(ctx, db, database, operation, target)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(receipt)
}
