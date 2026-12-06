package deviceprovisioning

import (
	"context"
	"database/sql"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
)

// ConfigurationPromotion names one existing identity and one approved desired
// head. The operator never passes a configuration body or a policy envelope.
type ConfigurationPromotion struct {
	Device       string `json:"device"`
	Owner        string `json:"owner"`
	Key          string `json:"keyThumbprint"`
	Grant        string `json:"grantHash"`
	HeadRevision int64  `json:"headRevision"`
	HeadHash     string `json:"headHash"`
}

func (ConfigurationPromotion) String() string     { return "ConfigurationPromotion([redacted])" }
func (p ConfigurationPromotion) GoString() string { return p.String() }

// PromoteDeviceConfiguration makes this device require its approved layers.
// The ordinary policy publisher still verifies the signed head and its live
// dependencies before writing the next device-bound policy.
func PromoteDeviceConfiguration(ctx context.Context, db *sql.DB, p ConfigurationPromotion) error {
	if ctx == nil || ctx.Err() != nil || db == nil || !configurationObjectID.MatchString(p.Device) || len(p.Device) < 8 ||
		!archiveAdmissionDigest(p.Owner) || !archiveAdmissionDigest(p.Key) || !archiveAdmissionDigest(p.Grant) ||
		p.HeadRevision < 1 || p.HeadRevision > 9007199254740991 || !configurationBodyHash.MatchString(p.HeadHash) {
		return enrollment.ErrDenied
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return enrollment.ErrUnavailable
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `SET LOCAL search_path TO pg_catalog,pg_temp`); err != nil {
		return enrollment.ErrUnavailable
	}
	var owner bool
	if err = tx.QueryRowContext(ctx, `SELECT current_user=session_user AND current_user=pg_get_userbyid(datdba)
 FROM pg_catalog.pg_database WHERE datname=current_database()`).Scan(&owner); err != nil || !owner {
		return enrollment.ErrDenied
	}
	// Keep the publication lock order: account, enrolled device, desired head.
	var accountUntil int64
	if err = tx.QueryRowContext(ctx, `SELECT valid_until FROM public.identity_accounts
 WHERE owner=$1 AND grant_hash=$2 AND enabled FOR UPDATE`, p.Owner, p.Grant).Scan(&accountUntil); err != nil {
		return enrollment.ErrDenied
	}
	var required bool
	if err = tx.QueryRowContext(ctx, `SELECT managed_configuration_required FROM public.identity_devices
 WHERE id=$1 AND owner=$2 AND jkt=$3 AND active AND approved FOR UPDATE`, p.Device, p.Owner, p.Key).Scan(&required); err != nil {
		return enrollment.ErrDenied
	}
	var actor string
	if err = tx.QueryRowContext(ctx, `SELECT v.actor FROM public.managed_configuration_heads h
 JOIN public.managed_configuration_versions v ON v.device=h.device AND v.revision=h.revision AND v.body_hash=h.body_hash
 JOIN public.managed_configuration_previews p ON p.id=v.preview AND p.actor=v.actor AND p.body_hash=v.body_hash
 WHERE h.device=$1 AND v.owner=$2 AND v.jkt=$3 AND v.grant_hash=$4 AND h.revision=$5 AND h.body_hash=$6
  AND v.approved_at_ms>=p.issued_at_ms AND v.approved_at_ms<p.expires_at_ms
  AND EXISTS(SELECT 1 FROM public.managed_configuration_requests r WHERE r.actor=v.actor AND r.receipt=v.approval_receipt
   AND r.action='configuration.publish' AND r.target_kind='device' AND r.target_id=h.device AND r.state='published')
 FOR SHARE OF h`, p.Device, p.Owner, p.Key, p.Grant, p.HeadRevision, p.HeadHash).Scan(&actor); err != nil {
		return enrollment.ErrDenied
	}
	var publishUntil, assignUntil int64
	for _, right := range []struct {
		action string
		until  *int64
	}{{"configuration.publish", &publishUntil}, {"configuration.assignments.write", &assignUntil}} {
		if err = tx.QueryRowContext(ctx, `SELECT expires FROM public.catalog_acl
 WHERE actor=$1 AND action IN ($2,'*') AND target_kind IN ('device','*') AND target_id IN ($3,'*')
  AND expires>extract(epoch FROM clock_timestamp()) ORDER BY target_id LIMIT 1 FOR SHARE`, actor, right.action, p.Device).Scan(right.until); err != nil {
			return enrollment.ErrDenied
		}
	}
	var current bool
	if err = tx.QueryRowContext(ctx, `SELECT extract(epoch FROM clock_timestamp())<LEAST($1::bigint,$2::bigint,$3::bigint)`,
		accountUntil, publishUntil, assignUntil).Scan(&current); err != nil || !current {
		return enrollment.ErrDenied
	}
	if !required {
		if _, err = tx.ExecContext(ctx, `UPDATE public.identity_devices
 SET managed_configuration_required=true,refresh_after=0,retry_after=0,publication_error='' WHERE id=$1`, p.Device); err != nil {
			return enrollment.ErrUnavailable
		}
	}
	if tx.Commit() != nil {
		return enrollment.ErrUnavailable
	}
	return nil
}
