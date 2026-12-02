package main

import (
	"context"
	"crypto/ecdsa"
	"path/filepath"
	"strings"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusauthority"
)

const routeDiagnosticConfigEnvironment = "SYN443_SUPPORT_ROUTE_DIAGNOSTIC_CONFIG"
const routeDiagnosticEpochEnvironment = "SYN443_SUPPORT_ROUTE_DIAGNOSTIC_EPOCH_FILE"

// Separate public verification trust only. No archive storage key, CONFIG
// signer, layer secret, mTLS client or caller-controlled target is accepted.
type routeDiagnosticStartupConfig struct {
	ConfigRoots map[string]string `json:"configRoots"`
}

func (routeDiagnosticStartupConfig) String() string {
	return "RouteDiagnosticStartupConfig([redacted])"
}
func (c routeDiagnosticStartupConfig) GoString() string { return c.String() }

type routeDiagnosticStartup struct {
	head  supportstatusauthority.EpochHead
	roots map[string]*ecdsa.PublicKey
}

func (*routeDiagnosticStartup) String() string     { return "RouteDiagnosticStartup([redacted])" }
func (c *routeDiagnosticStartup) GoString() string { return c.String() }

func loadEnrollmentRouteDiagnostic(ctx context.Context, configPath, epochPath string, identityConfig enrollment.Config, read func(string, int64) ([]byte, error)) (*routeDiagnosticStartup, error) {
	if configPath == "" && epochPath == "" {
		return nil, nil
	}
	if configPath == "" || epochPath == "" || ctx == nil || ctx.Err() != nil || read == nil {
		return nil, identity.ErrInvalid
	}
	for _, path := range []string{configPath, epochPath} {
		if len(path) > 4096 || !filepath.IsAbs(path) || filepath.Clean(path) != path || strings.IndexByte(path, 0) >= 0 {
			return nil, identity.ErrInvalid
		}
	}
	if configPath == epochPath {
		return nil, identity.ErrInvalid
	}
	raw, err := read(configPath, 8192)
	defer clear(raw)
	var c routeDiagnosticStartupConfig
	if err != nil || len(raw) == 0 || len(raw) > 8192 || identity.Decode(raw, &c, true) != nil {
		return nil, identity.ErrInvalid
	}
	configRoots, err := enrollment.PublicRoots(enrollment.Config{Roots: c.ConfigRoots})
	if err != nil {
		return nil, identity.ErrInvalid
	}
	policyRoots, err := enrollment.PublicRoots(identityConfig)
	if err != nil {
		return nil, identity.ErrInvalid
	}
	configRoots, _, err = policy.CopySupportArchiveRoots(configRoots, policyRoots)
	if err != nil {
		return nil, identity.ErrInvalid
	}
	head, err := loadEnrollmentSupportStatusEpoch(ctx, epochPath)
	if err != nil || head == nil || ctx.Err() != nil {
		return nil, identity.ErrInvalid
	}
	return &routeDiagnosticStartup{head: head, roots: configRoots}, nil
}

func installEnrollmentRouteDiagnostic(ctx context.Context, api *enrollment.API, config *routeDiagnosticStartup) error {
	if config == nil {
		return nil
	}
	if ctx == nil || ctx.Err() != nil || api == nil || api.Store == nil || api.Store.DB == nil || config.head == nil || len(config.roots) == 0 {
		return identity.ErrInvalid
	}
	check, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := api.Store.RuntimeRole(check, false); err != nil {
		return identity.ErrInvalid
	}
	var allowed bool
	// Catalog inspection only. No command reads, migration, owner fallback or
	// activation-channel dependency. An installed sibling read capability is
	// accepted only at its exact signature, owner and fixed search path.
	err := api.Store.DB.QueryRowContext(check, `SELECT current_user='syn443_identity_api' AND session_user=current_user
 AND NOT EXISTS(SELECT 1 FROM unnest($1::text[]) required(signature) WHERE NOT EXISTS(
  SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace JOIN pg_database d ON d.datname=current_database()
  WHERE p.oid=to_regprocedure(required.signature) AND n.nspname='public' AND p.prosecdef AND p.proowner=d.datdba
   AND has_function_privilege(current_user,p.oid,'EXECUTE')
   AND EXISTS(SELECT 1 FROM unnest(p.proconfig) settings(value) WHERE replace(value,' ','')='search_path=pg_catalog,pg_temp')))
 AND NOT EXISTS(SELECT 1 FROM unnest($2::text[]) private(signature)
  WHERE COALESCE(has_function_privilege(to_regprocedure(private.signature),'EXECUTE'),true))
 AND NOT EXISTS(SELECT 1 FROM unnest($3::text[]) protected(name)
  WHERE to_regclass('public.'||protected.name) IS NULL)
 AND NOT EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' AND c.relname LIKE 'managed_support_route_diagnostic_%'
  AND ((c.relkind IN('r','p') AND (has_table_privilege(current_user,c.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
    OR has_any_column_privilege(current_user,c.oid,'SELECT,INSERT,UPDATE,REFERENCES')))
   OR(c.relkind='S' AND has_sequence_privilege(current_user,c.oid,'USAGE,SELECT,UPDATE'))))
 AND NOT EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace JOIN pg_database d ON d.datname=current_database()
  WHERE n.nspname='public' AND p.proname LIKE 'managed_support_route_%' AND has_function_privilege(current_user,p.oid,'EXECUTE')
   AND NOT EXISTS(SELECT 1 FROM unnest($1::text[]) required(signature) WHERE p.oid=to_regprocedure(required.signature))
   AND NOT COALESCE(p.oid=to_regprocedure('public.managed_support_route_activation_read(text,text,bigint,bigint,bigint)')
    AND p.prosecdef AND p.proowner=d.datdba AND EXISTS(SELECT 1 FROM unnest(p.proconfig) settings(value) WHERE replace(value,' ','')='search_path=pg_catalog,pg_temp'),false))`,
		[]string{
			"public.managed_support_route_device_candidate(text,text,text,text,bigint,bigint,bigint,boolean)",
			"public.managed_support_route_device_lock(text,text,text,text,bigint,bigint,bigint,text,boolean)",
			"public.managed_support_route_device_deliver(text,text,text,text,bigint,bigint,bigint,text,bigint)",
			"public.managed_support_route_device_complete(text,text,text,text,bigint,bigint,bigint,text,bigint,bytea)",
		}, []string{
			"public.managed_support_route_device_session(text,text,text,text,bigint,bigint,bigint)",
			"public.managed_support_route_device_audit(text,text,text,bigint,text,text)",
			"public.managed_support_route_control_authority(text,text,bigint,bigint,bigint)",
			"public.managed_support_status_device_session(text,text,text,text,bigint,bigint)",
		}, []string{
			"managed_support_route_diagnostic_commands", "managed_support_route_diagnostic_admissions", "managed_support_route_diagnostic_proofs",
			"managed_support_route_diagnostic_approvals", "managed_support_route_diagnostic_permits", "managed_support_route_diagnostic_deliveries",
			"managed_support_route_diagnostic_results", "managed_support_route_diagnostic_incarnations", "managed_support_route_diagnostic_incarnation_sequence",
		}).Scan(&allowed)
	if err != nil || !allowed || check.Err() != nil {
		return identity.ErrInvalid
	}
	if err = api.InstallSupportRouteDiagnostic(check, config.head, config.roots); err != nil || check.Err() != nil {
		return identity.ErrInvalid
	}
	return nil
}
