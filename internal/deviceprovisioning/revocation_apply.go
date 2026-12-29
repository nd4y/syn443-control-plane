package deviceprovisioning

import (
	"context"
	"database/sql"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
)

const revocationApplyAction = "configuration.revocation.apply"

// RevocationReceipt only acknowledges the control-plane transaction. It says
// nothing about cached routes, proxy credentials or remote peer withdrawal.
type RevocationReceipt struct {
	Device          string `json:"device"`
	RequestID       string `json:"requestId"`
	ControlAccess   string `json:"controlAccess"`
	RecordedAtMs    int64  `json:"recordedAtMs"`
	ProxyRevocation string `json:"proxyRevocation"`
}

func (RevocationReceipt) String() string   { return "RevocationReceipt([redacted])" }
func (RevocationReceipt) GoString() string { return "RevocationReceipt([redacted])" }

type revocationApplyInput struct {
	ID              string `json:"id"`
	ConfirmDevice   string `json:"confirmDevice"`
	ReviewRequestID string `json:"reviewRequestId"`
}

// Only the owner function may change registration and session access or
// inspect receipts. Reject a deployment where the API has broader grants.
func revocationApplyRoleRestricted(ctx context.Context, db *sql.DB) bool {
	var safe bool
	err := db.QueryRowContext(ctx, `SELECT
	 NOT has_column_privilege(current_user,'public.identity_devices','active','UPDATE')
	 AND NOT has_column_privilege(current_user,'public.identity_sessions','active','UPDATE')
	 AND NOT has_table_privilege(current_user,'public.managed_device_revocation_receipts','SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
	 AND NOT has_any_column_privilege(current_user,'public.managed_device_revocation_receipts','SELECT,INSERT,UPDATE,REFERENCES')
	 AND EXISTS (SELECT 1 FROM pg_catalog.pg_proc p
	    WHERE p.oid=pg_catalog.to_regprocedure('public.managed_device_revocation_apply(bigint,text,bigint)')
	      AND p.prosecdef AND p.proretset AND p.prorettype='record'::regtype
	      AND p.proowner=(SELECT relowner FROM pg_catalog.pg_class WHERE oid='public.managed_configuration_heads'::regclass)
	      AND p.proacl IS NOT NULL AND has_function_privilege(current_user,p.oid,'EXECUTE')
	      AND EXISTS (SELECT 1 FROM unnest(p.proconfig) s(v) WHERE replace(v,' ','')='search_path=pg_catalog,pg_temp')
	      AND NOT EXISTS (SELECT 1 FROM aclexplode(p.proacl) g
	        WHERE g.grantee NOT IN (p.proowner,'syn443_control_api'::regrole::oid) OR g.is_grantable AND g.grantee<>p.proowner))`).Scan(&safe)
	return err == nil && safe
}

func (c *ConfigurationControl) applyRevocation(ctx context.Context, actor string, envelope invitation.Envelope, until int64, current func() time.Time, bodyHash string, fresh bool) (RevocationReceipt, error) {
	var empty RevocationReceipt
	var input revocationApplyInput
	if ctx == nil || c == nil || c.Store == nil || c.Store.DB == nil || current == nil || current().Unix() >= until ||
		envelope.Version != 1 || envelope.Action != revocationApplyAction || !configurationRequestID.MatchString(envelope.RequestID) ||
		len(actor) != 43 || !configurationObjectID.MatchString(actor) || len(bodyHash) != 43 || !configurationObjectID.MatchString(bodyHash) ||
		identity.DecodeConfiguration(envelope.Payload, &input) != nil || !configurationObjectID.MatchString(input.ID) ||
		input.ConfirmDevice != input.ID || !configurationRequestID.MatchString(input.ReviewRequestID) || input.ReviewRequestID == envelope.RequestID {
		return empty, enrollment.ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if !revocationApplyRoleRestricted(ctx, c.Store.DB) {
		return empty, enrollment.ErrDenied
	}
	tx, err := c.Store.DB.BeginTx(ctx, nil)
	if err != nil {
		return empty, enrollment.ErrUnavailable
	}
	defer tx.Rollback()
	readUntil, err := layerACLUntil(ctx, tx, actor, "configuration.drafts.read", "device", input.ID, current().Unix())
	if err != nil {
		return empty, err
	}
	// A wildcard read grant is valid. Even an all-actions grant cannot
	// replace explicit consent to revoke this particular registration.
	var applyUntil, accountUntil int64
	err = tx.QueryRowContext(ctx, `SELECT expires FROM public.catalog_acl WHERE actor=$1 AND action=$2
	 AND target_kind='device' AND target_id=$3 AND expires>$4 FOR SHARE`, actor, revocationApplyAction, input.ID, current().Unix()).Scan(&applyUntil)
	if err == sql.ErrNoRows {
		return empty, enrollment.ErrDenied
	}
	if err != nil {
		return empty, enrollment.ErrUnavailable
	}
	// Do not take a shared lock that a concurrent caller would also have
	// to upgrade. The owner function rechecks under account -> device locks.
	err = tx.QueryRowContext(ctx, `SELECT a.valid_until FROM public.identity_accounts a
	 JOIN public.identity_devices d ON d.owner=a.owner WHERE d.id=$1 AND d.approved AND a.enabled`, input.ID).Scan(&accountUntil)
	if err == sql.ErrNoRows {
		return empty, enrollment.ErrDenied
	}
	if err != nil {
		return empty, enrollment.ErrUnavailable
	}
	until = min(until, readUntil, applyUntil, accountUntil)
	now := current().Unix()
	if now >= until {
		return empty, enrollment.ErrDenied
	}
	if !fresh {
		return empty, errConfigurationReauthentication
	}
	// The receipt binds the entire signed body. A retry needs a new proof
	// and fresh MFA even when the previous review has since aged out.
	var audit int64
	err = tx.QueryRowContext(ctx, `INSERT INTO public.catalog_audit(actor,action,target,request_id,observed_at,before_hash,after_hash,outcome)
	 VALUES($1,$2,$3,$4,$5,$6,'','authorized') RETURNING id`, actor, revocationApplyAction, input.ID, envelope.RequestID, now, bodyHash).Scan(&audit)
	if err != nil {
		return empty, enrollment.ErrUnavailable
	}
	if current().Unix() >= until {
		return empty, enrollment.ErrDenied
	}
	var outcome string
	var recorded int64
	err = tx.QueryRowContext(ctx, `SELECT outcome,recorded_at_ms FROM public.managed_device_revocation_apply($1,$2,$3)`,
		audit, input.ReviewRequestID, until).Scan(&outcome, &recorded)
	if current().Unix() >= until || err == sql.ErrNoRows {
		return empty, enrollment.ErrDenied
	}
	if err != nil {
		return empty, enrollment.ErrUnavailable
	}
	if outcome == "conflict" && recorded == 0 {
		return empty, enrollment.ErrConflict
	}
	if outcome != "revoked" || recorded < 1 || recorded > 9007199254740991 || recorded/1000 >= until {
		return empty, enrollment.ErrUnavailable
	}
	if err = tx.Commit(); err != nil {
		return empty, enrollment.ErrUnavailable
	}
	if current().Unix() >= until {
		return empty, enrollment.ErrDenied
	}
	return RevocationReceipt{
		Device: input.ID, RequestID: envelope.RequestID, ControlAccess: "revoked",
		RecordedAtMs: recorded, ProxyRevocation: "unsupported",
	}, nil
}
