package main

import (
	"context"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusauthority"
)

func installEnrollmentSupportReconnect(ctx context.Context, api *enrollment.API, head supportstatusauthority.EpochHead) error {
	if head == nil {
		return nil
	}
	if ctx == nil || ctx.Err() != nil || api == nil || api.Store == nil || api.Store.DB == nil || len(api.Roots) == 0 {
		return identity.ErrInvalid
	}
	check, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var allowed bool
	// Startup inspects catalog privileges only. Request handlers use the caller's existing authenticated session transaction.
	err := api.Store.DB.QueryRowContext(check, `SELECT current_user='syn443_identity_api' AND session_user='syn443_identity_api'
	 AND NOT EXISTS (SELECT 1 FROM pg_catalog.unnest($1::text[]) AS required(signature)
	  WHERE NOT COALESCE(pg_catalog.has_function_privilege(pg_catalog.to_regprocedure(required.signature), 'EXECUTE'), false))
	 AND NOT EXISTS (SELECT 1 FROM pg_catalog.unnest($2::text[]) AS private_function(signature)
	  WHERE COALESCE(pg_catalog.has_function_privilege(pg_catalog.to_regprocedure(private_function.signature), 'EXECUTE'), true))
	 AND NOT EXISTS (SELECT 1 FROM pg_catalog.unnest($3::text[]) AS protected(table_name)
	  WHERE pg_catalog.to_regclass(protected.table_name) IS NULL
	   OR pg_catalog.has_table_privilege(pg_catalog.to_regclass(protected.table_name), 'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
	   OR pg_catalog.has_any_column_privilege(pg_catalog.to_regclass(protected.table_name), 'SELECT,INSERT,UPDATE,REFERENCES'))`,
		[]string{
			"public.managed_support_reconnect_device_candidate(text,text,text,text,bigint,bigint)",
			"public.managed_support_reconnect_device_lock(text,text,text,text,text,bigint,bigint,boolean)",
			"public.managed_support_reconnect_device_deliver(text,text,text,text,text,bigint,bigint,text)",
			"public.managed_support_reconnect_device_record(text,text,text,text,text,bigint,bigint,text,text,text,bytea)",
		}, []string{
			"public.managed_support_reconnect_device_scope(text,text,text,text,bigint,bigint)",
			"public.managed_support_status_device_session(text,text,text,text,bigint,bigint)",
			"public.managed_support_reconnect_admission_authority(text,text,bigint,bigint)",
		}, []string{
			"public.managed_support_reconnect_commands", "public.managed_support_reconnect_admissions",
			"public.managed_support_reconnect_admission_proofs", "public.managed_support_reconnect_approvals",
			"public.managed_support_reconnect_permits", "public.managed_support_reconnect_results",
		}).Scan(&allowed)
	if err != nil || !allowed || check.Err() != nil {
		return identity.ErrInvalid
	}
	if err := api.InstallSupportReconnect(head); err != nil {
		return identity.ErrInvalid
	}
	return nil
}
