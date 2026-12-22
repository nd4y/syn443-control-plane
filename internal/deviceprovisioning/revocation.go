package deviceprovisioning

import (
	"context"
	"database/sql"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
)

const revocationReadAction = "configuration.revocation.get"

// RevocationStatus describes registration and broker records only. It never
// claims a cached configuration stopped working on the phone or at a proxy.
type RevocationStatus struct {
	Device          string `json:"device"`
	ControlAccess   string `json:"controlAccess"`
	NetBirdPeer     string `json:"netbirdPeer"`
	ProxyRevocation string `json:"proxyRevocation"`
	ObservedAtMs    int64  `json:"observedAtMs"`
}

func (RevocationStatus) String() string   { return "RevocationStatus([redacted])" }
func (RevocationStatus) GoString() string { return "RevocationStatus([redacted])" }

func revocationRoleRestricted(ctx context.Context, db *sql.DB) bool {
	var safe bool
	err := db.QueryRowContext(ctx, `SELECT
	 NOT has_table_privilege(current_user,'public.identity_overlay_broker','SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
	 AND NOT has_any_column_privilege(current_user,'public.identity_overlay_broker','SELECT,INSERT,UPDATE,REFERENCES')
	 AND EXISTS (SELECT 1 FROM pg_catalog.pg_proc p
	    WHERE p.oid=pg_catalog.to_regprocedure('public.managed_device_revocation_peer(bigint)')
	      AND p.prosecdef AND NOT p.proretset AND p.prorettype='text'::regtype
	      AND p.proowner=(SELECT relowner FROM pg_catalog.pg_class WHERE oid='public.managed_configuration_heads'::regclass)
	      AND p.proacl IS NOT NULL AND has_function_privilege(current_user,p.oid,'EXECUTE')
	      AND EXISTS (SELECT 1 FROM unnest(p.proconfig) s(v) WHERE replace(v,' ','')='search_path=pg_catalog,pg_temp')
	      AND NOT EXISTS (SELECT 1 FROM aclexplode(p.proacl) g
	        WHERE g.grantee NOT IN (p.proowner,'syn443_control_api'::regrole::oid) OR g.is_grantable AND g.grantee<>p.proowner))`).Scan(&safe)
	return err == nil && safe
}

// Keep revoked registrations out of the normal inventory, history, runtime
// and draft readers. The operator must already know the exact device ID.
func (c *ConfigurationControl) revocationStatus(ctx context.Context, actor, device, request string, until int64, current func() time.Time) (RevocationStatus, error) {
	var empty RevocationStatus
	if !configurationObjectID.MatchString(actor) || !configurationObjectID.MatchString(device) ||
		!configurationRequestID.MatchString(request) || current().Unix() >= until {
		return empty, enrollment.ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tx, err := c.Store.DB.BeginTx(ctx, nil)
	if err != nil {
		return empty, enrollment.ErrUnavailable
	}
	defer tx.Rollback()
	expiry, err := layerACLUntil(ctx, tx, actor, "configuration.drafts.read", "device", device, current().Unix())
	if err != nil {
		return empty, err
	}
	var active bool
	var accountUntil int64
	err = tx.QueryRowContext(ctx, `SELECT d.active,a.valid_until
	 FROM public.identity_devices d JOIN public.identity_accounts a ON a.owner=d.owner
	 WHERE d.id=$1 AND d.approved AND a.enabled FOR SHARE OF d,a`, device).Scan(&active, &accountUntil)
	if err == sql.ErrNoRows {
		return empty, enrollment.ErrDenied
	}
	if err != nil {
		return empty, enrollment.ErrUnavailable
	}
	until = min(until, expiry, accountUntil)
	if current().Unix() >= until {
		return empty, enrollment.ErrDenied
	}
	var audit int64
	err = tx.QueryRowContext(ctx, `INSERT INTO public.catalog_audit(actor,action,target,request_id,observed_at,before_hash,after_hash,outcome)
	 VALUES($1,$2,$3,$4,$5,'','','read') RETURNING id`, actor, revocationReadAction, device, request, current().Unix()).Scan(&audit)
	if err != nil {
		return empty, enrollment.ErrUnavailable
	}
	if current().Unix() >= until {
		return empty, enrollment.ErrDenied
	}
	var peer sql.NullString
	if err = tx.QueryRowContext(ctx, `SELECT public.managed_device_revocation_peer($1)`, audit).Scan(&peer); err != nil {
		return empty, enrollment.ErrUnavailable
	}
	if !peer.Valid {
		return empty, enrollment.ErrDenied
	}
	switch peer.String {
	case "untracked", "never_issued", "managed", "pending", "blocked", "confirmed":
	default:
		return empty, enrollment.ErrUnavailable
	}
	if err = layerACL(ctx, tx, actor, "configuration.drafts.read", "device", device, current().Unix()); err != nil {
		return empty, err
	}
	at := current()
	if at.Unix() >= until {
		return empty, enrollment.ErrDenied
	}
	if err = tx.Commit(); err != nil {
		return empty, enrollment.ErrUnavailable
	}
	if current().Unix() >= until {
		return empty, enrollment.ErrDenied
	}
	access := "revoked"
	if active {
		access = "active"
	}
	return RevocationStatus{Device: device, ControlAccess: access, NetBirdPeer: peer.String,
		ProxyRevocation: "unsupported", ObservedAtMs: at.UnixMilli()}, nil
}
