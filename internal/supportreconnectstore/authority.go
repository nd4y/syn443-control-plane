package supportreconnectstore

import (
	"context"
	"database/sql"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
)

type authority struct {
	live     supportstatus.ReconnectBinding
	operator supportstatus.ReconnectOperatorBinding
}

// authorize reads only the fixed reconnect grant. Shared device/account floors
// and the external epoch keep restore/revocation fencing consistent with status;
// no status ACL, command, result or permit can supply reconnect authority.
func (s *Store) authorize(ctx context.Context, tx *sql.Tx, check Check, at time.Time) (authority, error) {
	current := advancing(at)
	if check.Result != nil {
		result := *check.Result
		check.Result = &result
	}
	callerUntil, err := s.guard.Revalidate(ctx, tx, check, current())
	if err != nil || !timestamp(callerUntil) {
		return authority{}, ErrDenied
	}
	var account string
	if tx.QueryRowContext(ctx, `SELECT owner FROM public.identity_devices WHERE id=$1`, check.Command.TargetDevice).Scan(&account) != nil {
		return authority{}, ErrDenied
	}
	var enabled, active, approved bool
	var accountUntil, aclUntil, epoch, accountFloor, deviceFloor, incarnation int64
	var grant, actualAccount, key string
	if tx.QueryRowContext(ctx, `SELECT enabled,valid_until,grant_hash FROM public.identity_accounts WHERE owner=$1 FOR SHARE`, account).
		Scan(&enabled, &accountUntil, &grant) != nil || !enabled || !digest(grant) {
		return authority{}, ErrDenied
	}
	if tx.QueryRowContext(ctx, `SELECT owner,jkt,active,approved FROM public.identity_devices WHERE id=$1 FOR SHARE`, check.Command.TargetDevice).
		Scan(&actualAccount, &key, &active, &approved) != nil || actualAccount != account || !active || !approved || !digest(key) {
		return authority{}, ErrDenied
	}
	if tx.QueryRowContext(ctx, `SELECT expires FROM public.catalog_acl
	 WHERE actor=$1 AND action='support.reconnect.suggest' AND target_kind='device' AND target_id=$2 FOR SHARE`,
		check.RequestedBy, check.Command.TargetDevice).Scan(&aclUntil) != nil {
		return authority{}, ErrDenied
	}
	if tx.QueryRowContext(ctx, `SELECT security_epoch FROM public.managed_support_status_epoch WHERE singleton FOR SHARE`).Scan(&epoch) != nil {
		return authority{}, ErrDenied
	}
	if tx.QueryRowContext(ctx, `SELECT a.floor,d.floor,g.incarnation
	 FROM public.managed_support_status_account_floors a,public.managed_support_status_device_floors d,
	 public.managed_support_reconnect_incarnations g
	 WHERE a.owner=$1 AND d.device=$2 AND g.actor=$3 AND g.action='support.reconnect.suggest'
	 AND g.target_kind='device' AND g.target_id=d.device`, account, check.Command.TargetDevice, check.RequestedBy).
		Scan(&accountFloor, &deviceFloor, &incarnation) != nil {
		return authority{}, ErrDenied
	}
	head, err := s.head(ctx)
	atMs := current().UnixMilli()
	if err != nil || ctx.Err() != nil || !timestamp(atMs) || !timestamp(head) || head != epoch ||
		!timestamp(accountFloor) || !timestamp(deviceFloor) || !timestamp(incarnation) ||
		accountUntil < 1 || aclUntil < 1 || accountUntil > supportstatus.MaxInteger/1000 || aclUntil > supportstatus.MaxInteger/1000 {
		return authority{}, ErrDenied
	}
	until := min(accountUntil*1000, aclUntil*1000, callerUntil)
	a := authority{
		live: supportstatus.ReconnectBinding{TargetDevice: check.Command.TargetDevice, KeyThumbprint: key,
			AuthorizationBinding: identity.Hash([]byte(key + "\x00" + grant)), SecurityEpoch: epoch,
			RevocationFloor: max(accountFloor, deviceFloor), UntilMs: until},
		operator: supportstatus.ReconnectOperatorBinding{RequesterHash: check.RequestedBy, GrantIncarnation: incarnation, UntilMs: until},
	}
	if until <= atMs || a.live.KeyThumbprint != check.Command.KeyThumbprint ||
		a.live.AuthorizationBinding != check.Command.AuthorizationBinding || a.live.SecurityEpoch != check.Command.SecurityEpoch ||
		a.live.RevocationFloor != check.Command.RevocationFloor ||
		(check.RequestGrantIncarnation != 0 && check.RequestGrantIncarnation != incarnation) {
		return authority{}, ErrDenied
	}
	return a, nil
}

func timestamp(value int64) bool { return value > 0 && value <= supportstatus.MaxInteger }

func advancing(now time.Time) func() time.Time {
	started := time.Now()
	return func() time.Time { return now.Add(time.Since(started)) }
}
