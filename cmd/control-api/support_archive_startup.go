package main

import (
	"context"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/deviceprovisioning"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusauthority"
)

func installControlSupportArchive(ctx context.Context, control *deviceprovisioning.ConfigurationControl,
	head supportstatusauthority.EpochHead) error {
	if head == nil {
		return nil
	}
	if ctx == nil || ctx.Err() != nil || control == nil || control.Store == nil ||
		control.Store.DB == nil || control.SupportArchive != nil {
		return identity.ErrInvalid
	}
	check, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if !controlSupportSchemaAvailable(check, control.Store.DB, []string{
		"public.managed_support_archive_control_admit(text,text,text,text,text,integer,bigint,bigint,bytea,bytea,bigint,bigint)",
		"public.managed_support_archive_control_revalidate(text,text,text,text,text,integer,bigint,bigint,bigint,bigint)",
	}, []string{
		"public.managed_support_archive_commands",
		"public.managed_support_archive_admissions",
		"public.managed_support_archive_admission_proofs",
		"public.managed_support_archive_approvals",
		"public.managed_support_archive_permits",
		"public.managed_support_archive_receipts",
		"public.managed_support_archive_ciphertexts",
		"public.managed_support_archive_upload_receipts",
	}) {
		return identity.ErrInvalid
	}
	// The read and device-session projections arrived after the original archive
	// schema. Require a restricted owner-installed function, not PUBLIC EXECUTE.
	var allowed bool
	err := control.Store.DB.QueryRowContext(check, `SELECT current_user='syn443_control_api' AND session_user='syn443_control_api'
 AND NOT COALESCE(pg_catalog.has_function_privilege(pg_catalog.to_regprocedure(
  'public.managed_support_archive_device_authority(text,text,text,text,bigint,bigint,bigint)'),'EXECUTE'),true)
 AND EXISTS (
  SELECT 1 FROM pg_catalog.pg_proc p
  WHERE p.oid=pg_catalog.to_regprocedure('public.managed_support_archive_control_get(text,text,text,text,text,bigint,bigint,bigint,bigint)')
   AND p.prokind='f' AND p.prosecdef AND p.proretset AND p.prorettype='record'::regtype
   AND p.proowner=(SELECT relowner FROM pg_catalog.pg_class WHERE oid='public.managed_support_archive_commands'::regclass)
   AND EXISTS (SELECT 1 FROM pg_catalog.unnest(p.proconfig) s(v) WHERE replace(v,' ','')='search_path=pg_catalog,pg_temp')
   AND p.proacl IS NOT NULL AND pg_catalog.has_function_privilege(current_user,p.oid,'EXECUTE')
   AND NOT EXISTS (SELECT 1 FROM pg_catalog.aclexplode(p.proacl) g
     WHERE g.grantee<>p.proowner AND (g.grantee<>'syn443_control_api'::regrole::oid OR g.is_grantable)))`).Scan(&allowed)
	if err != nil || !allowed || check.Err() != nil {
		return identity.ErrInvalid
	}
	backend, err := deviceprovisioning.NewSupportArchiveOperator(control.Store, head)
	if err != nil {
		return identity.ErrInvalid
	}
	control.SupportArchive = backend
	return nil
}
