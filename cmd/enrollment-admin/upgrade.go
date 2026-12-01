package main

import (
	"context"
	"database/sql"
	"errors"

	"github.com/nd4y/syn443-control-plane/internal/catalog"
	"github.com/nd4y/syn443-control-plane/internal/deviceprovisioning"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
)

// upgradeControlPlane runs against an existing, dedicated installation with
// its runtime roles already provisioned. It never reads an authorization file.
func upgradeControlPlane(ctx context.Context, db *sql.DB) error {
	// The catalog creates a compatibility view. The configuration schema
	// installs its final indexed definition after all dependencies are present.
	return upgradeControlPlaneDefinitions(ctx, db, []string{
		enrollment.Schema, enrollment.Roles,
		catalog.Schema, invitation.Schema, catalog.Roles, invitation.Roles,
		deviceprovisioning.ConfigurationSchema, deviceprovisioning.ConfigurationRoles,
	})
}

func upgradeControlPlaneDefinitions(ctx context.Context, db *sql.DB, definitions []string) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `SET LOCAL search_path TO pg_catalog, pg_temp`); err != nil {
		return err
	}

	var owned bool
	err = tx.QueryRowContext(ctx, `SELECT current_user = session_user
		AND pg_catalog.pg_get_userbyid(d.datdba) = current_user
		AND (SELECT count(*) = 4 FROM pg_catalog.pg_class c
			JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
			WHERE n.nspname = 'public' AND c.relkind = 'r' AND c.relowner = d.datdba
			AND c.relname IN ('identity_accounts','identity_devices','catalog_acl','managed_configuration_layer_heads'))
		FROM pg_catalog.pg_database d WHERE d.datname = current_database()`).Scan(&owned)
	if err != nil {
		return err
	}
	if !owned {
		return errors.New("existing control plane and its database owner required")
	}
	var locked bool
	if err = tx.QueryRowContext(ctx, `SELECT pg_catalog.pg_try_advisory_xact_lock(pg_catalog.hashtextextended('syn443/control-plane-upgrade/v1',0))`).Scan(&locked); err != nil {
		return err
	}
	if !locked {
		return errors.New("control plane upgrade already in progress")
	}
	if _, err = tx.ExecContext(ctx, `SET LOCAL search_path TO public, pg_temp`); err != nil {
		return err
	}

	for _, definition := range definitions {
		if _, err = tx.ExecContext(ctx, definition); err != nil {
			return err
		}
	}
	return tx.Commit()
}
