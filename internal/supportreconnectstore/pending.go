package supportreconnectstore

import (
	"context"
	"database/sql"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
)

// Capacity one matches the single explicit foreground suggestion. Separate
// request IDs must serialize on the already verified device before either can
// reserve a command. Do not upgrade the shared device row lock: concurrent
// authenticated requests may both hold that lock already.
func pendingLock(ctx context.Context, tx *sql.Tx, device string) error {
	_, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "support-reconnect/device/"+device)
	if err != nil {
		return ErrUnavailable
	}
	return nil
}

// Only a new command uses capacity. The transaction is READ COMMITTED, so this
// statement sees the prior holder's commit after the per-device lock wait.
// Canceled/completed, expired or permanently superseded authority does not
// occupy a slot. Expired first permits cannot be renewed and also release it.
// No other actor's ACL is locked here, avoiding new cross-actor lock ordering;
// an uncommitted cancellation/revocation can conservatively yield a conflict.
func pendingAvailable(ctx context.Context, tx *sql.Tx, current supportstatus.ReconnectCommand, at time.Time) error {
	var full bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS(
	 SELECT 1 FROM public.managed_support_reconnect_commands pending
	 JOIN public.catalog_acl acl ON acl.actor=pending.requested_by AND acl.action='support.reconnect.suggest'
	  AND acl.target_kind='device' AND acl.target_id=pending.device
	 JOIN public.managed_support_reconnect_incarnations incarnation ON incarnation.actor=acl.actor
	  AND incarnation.action=acl.action AND incarnation.target_kind=acl.target_kind AND incarnation.target_id=acl.target_id
	  AND incarnation.incarnation=pending.request_grant_incarnation
	 LEFT JOIN public.managed_support_reconnect_permits permit ON permit.command_id=pending.id
	 WHERE pending.device=$1 AND pending.state='requested' AND pending.expires_at_ms>$2
	  AND acl.expires>$2/1000 AND (permit.command_id IS NULL OR permit.expires_at_ms>$2)
	  AND convert_from(pending.command,'UTF8')::jsonb->>'action'='runtime.reconnect.suggest.v1'
	  AND convert_from(pending.command,'UTF8')::jsonb->>'keyThumbprint'=$3
	  AND convert_from(pending.command,'UTF8')::jsonb->>'authorizationBinding'=$4
	  AND convert_from(pending.command,'UTF8')::jsonb->>'securityEpoch'=$5::bigint::text
	  AND convert_from(pending.command,'UTF8')::jsonb->>'revocationFloor'=$6::bigint::text
	)`, current.TargetDevice, at.UnixMilli(), current.KeyThumbprint, current.AuthorizationBinding, current.SecurityEpoch, current.RevocationFloor).Scan(&full)
	if err != nil {
		return ErrUnavailable
	}
	if full {
		return supportstatus.ErrConflict
	}
	return nil
}
