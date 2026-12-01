package deviceprovisioning

import (
	"context"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusauthority"
)

const SupportRouteDiagnosticControlEnvironment = "SYN443_SUPPORT_ROUTE_DIAGNOSTIC_CONTROL_CONFIG"

type routeDiagnosticControlFiles struct {
	SchemaVersion        int    `json:"schemaVersion"`
	EpochFile            string `json:"epochFile"`
	ActivationClientFile string `json:"activationClientFile"`
	RetentionSeconds     int64  `json:"retentionSeconds"`
}

// RouteDiagnosticControlRuntime owns only a dedicated CONTROL client and local
// epoch reader. It has no Enrollment key, SQL connection, signing or install.
type RouteDiagnosticControlRuntime struct {
	Epoch      supportstatusauthority.EpochHead
	Activation *RouteDiagnosticActivationInspectionClient
	Retention  time.Duration
}

func (RouteDiagnosticControlRuntime) String() string {
	return "RouteDiagnosticControlRuntime([redacted])"
}
func (v RouteDiagnosticControlRuntime) GoString() string { return v.String() }

// ReadRouteDiagnosticControlRuntime reads only finite owner-local files. An
// absent dedicated opt-in performs no file, SQL, listener or network operation.
func ReadRouteDiagnosticControlRuntime(ctx context.Context, path string) (RouteDiagnosticControlRuntime, error) {
	zero := RouteDiagnosticControlRuntime{}
	if path == "" {
		return zero, nil
	}
	if ctx == nil || ctx.Err() != nil {
		return zero, enrollment.ErrDenied
	}
	raw, err := readRouteActivationPrivateFile(path, 4096)
	defer clear(raw)
	var files routeDiagnosticControlFiles
	if err != nil || identity.DecodeOperatorDocument(raw, &files) != nil || files.SchemaVersion != 1 || files.RetentionSeconds < 900 || files.RetentionSeconds > 2592000 ||
		files.EpochFile == path || files.ActivationClientFile == path || files.EpochFile == files.ActivationClientFile {
		return zero, enrollment.ErrDenied
	}
	// Reuse only the established bounded private TLS file loader. The temporary
	// legacy handle is immediately narrowed and never escapes this constructor.
	loaded, err := ReadRouteDiagnosticWorkerRuntime(ctx, files.EpochFile, files.ActivationClientFile)
	if err != nil || loaded.Epoch == nil {
		return zero, enrollment.ErrDenied
	}
	client, err := inspectionClient(loaded.Activation)
	if err != nil || ctx.Err() != nil {
		if client != nil {
			client.Close()
		}
		return zero, enrollment.ErrDenied
	}
	return RouteDiagnosticControlRuntime{loaded.Epoch, client, time.Duration(files.RetentionSeconds) * time.Second}, nil
}

// RouteDiagnosticControlSchemaAvailable inspects metadata only. Owner migrations
// remain a separate prerequisite; neither the raw wrappers nor their private
// helpers may be executable by CONTROL, including owner-upgrade leftovers.
func RouteDiagnosticControlSchemaAvailable(ctx context.Context, store *enrollment.Store) error {
	if ctx == nil || ctx.Err() != nil || store == nil || store.DB == nil {
		return enrollment.ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	var allowed bool
	err := store.DB.QueryRowContext(ctx, `WITH required(signature,outputs) AS (VALUES
 ('public.managed_support_route_control_candidate_projection(text,text,text,bytea,text,bigint,bigint,bigint,bigint)',
  ARRAY['command','state','key_thumbprint','binding_hash','security_epoch','revocation_floor','grant_incarnation','authority_until_ms','offline_until_ms','activation_hash','activation_generation','activation_at_ms','check_count','request_hash','created_at_ms','admission_until_ms']::text[]),
 ('public.managed_support_route_control_fence_projection(text,text,text,bytea,text,bigint,bigint,bigint,bigint)',
  ARRAY['command','state','key_thumbprint','binding_hash','security_epoch','revocation_floor','grant_incarnation','authority_until_ms','offline_until_ms','activation_hash','activation_generation','activation_at_ms','check_count','request_hash','created_at_ms','admission_until_ms']::text[]),
 ('public.managed_support_route_control_admit(text,text,text,bytea,text,bigint,bigint,bigint,bigint,bytea,text,integer,bigint,bigint,bigint)',
  ARRAY['command','state','response_until_ms']::text[])
 ) SELECT current_user=session_user AND r.rolname='syn443_control_api'
 AND NOT(r.rolsuper OR r.rolinherit OR r.rolbypassrls OR r.rolcreatedb OR r.rolcreaterole OR r.rolreplication)
 AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_auth_members m WHERE m.member=r.oid)
 AND NOT EXISTS(SELECT 1 FROM required q WHERE NOT EXISTS(
  SELECT 1 FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_database d ON d.datname=current_database()
  WHERE p.oid=pg_catalog.to_regprocedure(q.signature) AND p.prosecdef AND p.proowner=d.datdba
   AND pg_catalog.has_function_privilege(current_user,p.oid,'EXECUTE')
   AND EXISTS(SELECT 1 FROM pg_catalog.unnest(p.proconfig) s(value) WHERE replace(value,' ','')='search_path=pg_catalog,pg_temp')
   AND p.proargnames[p.pronargs+1:array_length(p.proargnames,1)]=q.outputs
   AND array_length(p.proallargtypes,1)=p.pronargs+array_length(q.outputs,1)
   AND p.proallargtypes[p.pronargs+1:array_length(p.proallargtypes,1)]=CASE WHEN array_length(q.outputs,1)=3
    THEN ARRAY['bytea'::regtype::oid,'text'::regtype::oid,'bigint'::regtype::oid]
    ELSE ARRAY['bytea'::regtype::oid,'text'::regtype::oid,'text'::regtype::oid,'text'::regtype::oid,
     'bigint'::regtype::oid,'bigint'::regtype::oid,'bigint'::regtype::oid,'bigint'::regtype::oid,'bigint'::regtype::oid,
     'text'::regtype::oid,'bigint'::regtype::oid,'bigint'::regtype::oid,'integer'::regtype::oid,'text'::regtype::oid,'bigint'::regtype::oid,'bigint'::regtype::oid] END))
 AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
  WHERE n.nspname='public' AND p.proname LIKE 'managed_support_route_control_%'
   AND NOT EXISTS(SELECT 1 FROM required q WHERE p.oid=pg_catalog.to_regprocedure(q.signature))
   AND pg_catalog.has_function_privilege(current_user,p.oid,'EXECUTE'))
 AND NOT EXISTS(SELECT 1 FROM(VALUES('managed_support_route_diagnostic_commands'),('managed_support_route_diagnostic_admissions'),
  ('managed_support_route_diagnostic_proofs'),('managed_support_route_diagnostic_approvals'),('managed_support_route_diagnostic_permits'),
  ('managed_support_route_diagnostic_results'),('managed_support_route_diagnostic_incarnations'),('managed_support_route_diagnostic_deliveries'),
  ('managed_support_status_epoch'),('managed_support_status_account_floors'),('managed_support_status_device_floors')) t(name)
  WHERE COALESCE(pg_catalog.has_table_privilege(current_user,pg_catalog.to_regclass('public.'||t.name),'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER'),true)
   OR COALESCE(pg_catalog.has_any_column_privilege(current_user,pg_catalog.to_regclass('public.'||t.name),'SELECT,INSERT,UPDATE,REFERENCES'),true))
 AND NOT pg_catalog.has_column_privilege(current_user,'public.identity_devices','publication','SELECT')
 FROM pg_catalog.pg_roles r WHERE r.rolname=session_user`).Scan(&allowed)
	if err != nil || !allowed || ctx.Err() != nil {
		return enrollment.ErrDenied
	}
	return nil
}
