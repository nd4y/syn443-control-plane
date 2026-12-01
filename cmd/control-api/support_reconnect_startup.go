package main

import (
	"context"
	"database/sql"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/deviceprovisioning"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusauthority"
)

func installControlSupportReconnect(ctx context.Context, control *deviceprovisioning.ConfigurationControl,
	head supportstatusauthority.EpochHead) error {
	if head == nil {
		return nil
	}
	if ctx == nil || ctx.Err() != nil || control == nil || control.Store == nil ||
		control.Store.DB == nil || control.SupportReconnect != nil {
		return identity.ErrInvalid
	}
	if !controlSupportSchemaAvailable(ctx, control.Store.DB, []string{
		"public.managed_support_reconnect_admit(text,text,text,text,integer,bigint,bigint,bytea,bytea,bigint,bigint)",
		"public.managed_support_reconnect_admission_revalidate(text,text,text,text,integer,bigint,bigint)",
	}, []string{
		"public.managed_support_reconnect_commands",
		"public.managed_support_reconnect_admissions",
		"public.managed_support_reconnect_admission_proofs",
		"public.managed_support_reconnect_approvals",
		"public.managed_support_reconnect_permits",
		"public.managed_support_reconnect_results",
	}) {
		return identity.ErrInvalid
	}
	backend, err := deviceprovisioning.NewSupportReconnectOperator(control.Store, head)
	if err != nil {
		return identity.ErrInvalid
	}
	control.SupportReconnect = backend
	return nil
}

func controlSupportSchemaAvailable(ctx context.Context, db *sql.DB, entryPoints, protectedTables []string) bool {
	check, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var allowed bool
	err := db.QueryRowContext(check, `SELECT current_user='syn443_control_api' AND session_user='syn443_control_api'
 AND NOT EXISTS (
  SELECT 1 FROM pg_catalog.unnest($1::text[]) AS need(signature)
  WHERE NOT COALESCE(pg_catalog.has_function_privilege(pg_catalog.to_regprocedure(need.signature),'EXECUTE'),false)
 )
 AND NOT EXISTS (
  SELECT 1 FROM pg_catalog.unnest($2::text[]) AS raw(relation)
  WHERE COALESCE(pg_catalog.has_table_privilege(pg_catalog.to_regclass(raw.relation),
         'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER'),true)
     OR COALESCE(pg_catalog.has_any_column_privilege(pg_catalog.to_regclass(raw.relation),
         'SELECT,INSERT,UPDATE,REFERENCES'),true)
 )`, entryPoints, protectedTables).Scan(&allowed)
	return err == nil && allowed && check.Err() == nil
}
