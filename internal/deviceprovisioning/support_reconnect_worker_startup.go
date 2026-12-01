package deviceprovisioning

import (
	"context"
	"database/sql"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusauthority"
)

const SupportReconnectEpochEnvironment = "SYN443_SUPPORT_RECONNECT_EPOCH_FILE"

// LoadSupportReconnectWorkerEpoch checks the same private file format used
// by the support authority. An empty path requires no feature dependencies.
func LoadSupportReconnectWorkerEpoch(ctx context.Context, path string) (supportstatusauthority.EpochHead, error) {
	return loadSupportWorkerEpoch(ctx, path)
}

func loadSupportWorkerEpoch(ctx context.Context, path string) (supportstatusauthority.EpochHead, error) {
	if path == "" {
		return nil, nil
	}
	if ctx == nil || ctx.Err() != nil {
		return nil, enrollment.ErrDenied
	}
	head, err := supportstatusauthority.FileEpochHead(path)
	if err != nil {
		return nil, enrollment.ErrDenied
	}
	check, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if _, err = readSupportStatusEpoch(check, head); err != nil {
		return nil, err
	}
	return head, nil
}

const reconnectPrivateAuthority = "public.managed_support_reconnect_admission_authority(text,text,bigint,bigint)"

func preflightReconnectWorker(ctx context.Context, db *sql.DB, head supportstatusauthority.EpochHead, functions, privateFunctions []string) error {
	return preflightSupportWorker(ctx, db, head, functions, privateFunctions, []string{
		"public.managed_support_reconnect_commands",
		"public.managed_support_reconnect_admissions",
		"public.managed_support_reconnect_admission_proofs",
		"public.managed_support_reconnect_approvals",
		"public.managed_support_reconnect_permits",
		"public.managed_support_reconnect_results",
	})
}

func preflightSupportWorker(ctx context.Context, db *sql.DB, head supportstatusauthority.EpochHead, functions, privateFunctions, tables []string) error {
	if ctx == nil || ctx.Err() != nil || db == nil {
		return enrollment.ErrDenied
	}
	check, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if _, err := readSupportStatusEpoch(check, head); err != nil {
		return err
	}
	var allowed bool
	// Missing objects fail closed. Only catalog metadata is inspected.
	err := db.QueryRowContext(check, `SELECT current_user='syn443_identity_publisher' AND session_user='syn443_identity_publisher'
	 AND NOT has_schema_privilege(current_user,'public','CREATE')
	 AND EXISTS(SELECT 1 FROM pg_catalog.pg_roles r WHERE r.rolname=current_user
	  AND NOT(r.rolsuper OR r.rolinherit OR r.rolbypassrls OR r.rolcreatedb OR r.rolcreaterole)
	  AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_auth_members m WHERE m.member=r.oid))
	 AND NOT EXISTS(SELECT 1 FROM pg_catalog.unnest($1::text[]) AS need(signature)
	  WHERE NOT COALESCE(pg_catalog.has_function_privilege(pg_catalog.to_regprocedure(need.signature),'EXECUTE'),false))
	 AND NOT EXISTS(SELECT 1 FROM pg_catalog.unnest($2::text[]) AS private_fn(signature)
	  WHERE COALESCE(pg_catalog.has_function_privilege(pg_catalog.to_regprocedure(private_fn.signature),'EXECUTE'),true))
	 AND NOT EXISTS(SELECT 1 FROM pg_catalog.unnest($3::text[]) AS protected(tbl)
	  WHERE to_regclass(protected.tbl) IS NULL
	   OR has_table_privilege(current_user,to_regclass(protected.tbl),'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
	   OR has_any_column_privilege(current_user,to_regclass(protected.tbl),'SELECT,INSERT,UPDATE,REFERENCES'))`,
		functions, privateFunctions, tables).Scan(&allowed)
	if err != nil || !allowed || check.Err() != nil {
		return enrollment.ErrDenied
	}
	return nil
}

// InstallSupportReconnectApproval is a startup-only action. The configured
// CONFIG signing authority and OIDC verifier already belong to this worker.
func (w *ConfigurationWorker) InstallSupportReconnectApproval(ctx context.Context, head supportstatusauthority.EpochHead) error {
	if head == nil {
		return nil
	}
	if w == nil || w.publisher == nil || w.publisher.Store == nil || w.publisher.Verifier == nil ||
		w.publisher.Key == nil || w.supportReconnectEpoch != nil {
		return enrollment.ErrDenied
	}
	if err := preflightReconnectWorker(ctx, w.publisher.Store.DB, head, []string{
		"public.managed_support_reconnect_config_candidates(bigint,bigint)",
		"public.managed_support_reconnect_config_fence(text,text,text,text,text,text,text,bigint,bigint,bigint,bigint,bigint)",
		"public.managed_support_reconnect_config_record(text,text,text,text,text,text,text,bigint,bigint,bigint,bigint,bigint,bigint,bytea)",
		"public.managed_support_reconnect_config_prune(bigint)",
	}, []string{reconnectPrivateAuthority}); err != nil {
		return err
	}
	w.supportReconnectEpoch = head
	return nil
}

func (w *ConfigurationWorker) SupportReconnectApprovalEnabled() bool {
	return w != nil && w.supportReconnectEpoch != nil
}

func (w *ConfigurationWorker) RunSupportReconnectApprovalOnce(ctx context.Context, now time.Time) error {
	if !w.SupportReconnectApprovalEnabled() {
		return enrollment.ErrDenied
	}
	return w.publisher.runSupportReconnectApproval(ctx, now, w.supportReconnectEpoch)
}

// CheckRuntime is a startup check for the closed POLICY projections. The
// issuer will separately revalidate its authority and keys on every step.
func (p *SupportReconnectPolicyIssuer) CheckRuntime(ctx context.Context) error {
	if p == nil || p.store == nil || !validReconnectPolicyKeySet(p.issuer) {
		return enrollment.ErrDenied
	}
	return preflightReconnectWorker(ctx, p.store.DB, p.head, []string{
		"public.managed_support_reconnect_policy_candidate(bigint,bigint)",
		"public.managed_support_reconnect_policy_finish(text,bigint,bigint,text,text,bytea,bigint,bigint)",
	}, []string{reconnectPrivateAuthority, "public.managed_support_reconnect_policy_scope(text,bigint,bigint)"})
}
