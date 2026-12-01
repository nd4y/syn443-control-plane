// Package supportstatusauthority reads LOG-07 authority inside an existing
// owner transaction. It has no runtime database or configuration loader.
package supportstatusauthority

import (
	"context"
	"database/sql"
	_ "embed"
	"encoding/base64"
	"errors"
	"regexp"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
)

//go:embed schema.sql
var Schema string

//go:embed roles.sql
var Roles string

var ErrDenied = errors.New("support_status_authority_denied")

var deviceID = regexp.MustCompile(`^[A-Za-z0-9_-]{8,64}$`)

// EpochHead supplies current trusted deployment state outside PostgreSQL.
// It must be a bounded local read, independent of the database backup, and
// must not use a request's epoch, the database's epoch or a fallback value.
type EpochHead func(context.Context) (int64, error)

type Reader struct {
	head EpochHead
}

func New(head EpochHead) (*Reader, error) {
	if head == nil {
		return nil, ErrDenied
	}
	return &Reader{head: head}, nil
}

// Current is evidence under the caller's account, device, ACL and epoch row
// locks. It carries no device session or operator authentication assertions.
type Current struct {
	KeyThumbprint, AuthorizationBinding string
	SecurityEpoch, RevocationFloor      int64
	RequestGrantIncarnation             int64
	UntilMs                             int64
	observedAtMs                        int64
}

func (Current) String() string   { return "SupportStatusAuthority([redacted])" }
func (Current) GoString() string { return "SupportStatusAuthority([redacted])" }

// AllowsUntil checks a proposed effective lifetime, such as a new permit
// expiry, rather than changing the original immutable requested TTL.
func (a Current) AllowsUntil(deadlineMs int64) bool {
	return a.observedAtMs > 0 && deadlineMs > a.observedAtMs && deadlineMs <= a.UntilMs
}

func digest(value string) bool {
	if len(value) != 43 {
		return false
	}
	bytes, err := base64.RawURLEncoding.Strict().DecodeString(value)
	return err == nil && len(bytes) == 32 && base64.RawURLEncoding.EncodeToString(bytes) == value
}

func owner(ctx context.Context, tx *sql.Tx) bool {
	var allowed bool
	err := tx.QueryRowContext(ctx, `SELECT current_user=session_user AND EXISTS (
		SELECT 1 FROM pg_catalog.pg_database d WHERE d.datname=pg_catalog.current_database()
		 AND pg_catalog.pg_get_userbyid(d.datdba)=current_user
	) AND (
		SELECT count(*)=4 AND bool_and(pg_catalog.pg_get_userbyid(c.relowner)=current_user AND c.relkind='r')
		FROM pg_catalog.pg_class c WHERE c.oid IN (
		 'public.managed_support_status_epoch'::regclass,'public.managed_support_status_account_floors'::regclass,
		 'public.managed_support_status_device_floors'::regclass,'public.managed_support_status_grant_incarnations'::regclass
		)
	)`).Scan(&allowed)
	return err == nil && allowed
}

// Read locks existing authority in account, device, exact operator ACL,
// epoch order before any caller acquires the status command lock. An existing
// device transaction may already hold account/device/session locks. The
// caller must retain this transaction for any subsequent protected effect,
// and read again after command/audit waits before committing that effect.
func (r *Reader) Read(ctx context.Context, tx *sql.Tx, device, requester string, now time.Time) (Current, error) {
	start := time.Now()
	if r == nil || r.head == nil || ctx == nil || tx == nil || !deviceID.MatchString(device) ||
		!digest(requester) || now.UnixMilli() < 1 || now.UnixMilli() > supportstatus.MaxInteger || !owner(ctx, tx) {
		return Current{}, ErrDenied
	}

	// This first read obtains the account locator only. The locked device
	// read below must still match the exact account.
	var accountID string
	if err := tx.QueryRowContext(ctx, `SELECT owner FROM public.identity_devices WHERE id=$1`, device).
		Scan(&accountID); err != nil {
		return Current{}, ErrDenied
	}
	var enabled bool
	var accountUntil int64
	var grant string
	if err := tx.QueryRowContext(ctx, `SELECT enabled,valid_until,grant_hash
	 FROM public.identity_accounts WHERE owner=$1 FOR SHARE`, accountID).
		Scan(&enabled, &accountUntil, &grant); err != nil || !enabled || !digest(grant) {
		return Current{}, ErrDenied
	}
	var actualAccount, key string
	var active, approved bool
	if err := tx.QueryRowContext(ctx, `SELECT owner,jkt,active,approved
	 FROM public.identity_devices WHERE id=$1 FOR SHARE`, device).
		Scan(&actualAccount, &key, &active, &approved); err != nil || actualAccount != accountID ||
		!active || !approved || !digest(key) {
		return Current{}, ErrDenied
	}
	var aclUntil int64
	if err := tx.QueryRowContext(ctx, `SELECT expires FROM public.catalog_acl
	 WHERE actor=$1 AND action='support.status.request' AND target_kind='device' AND target_id=$2 FOR SHARE`,
		requester, device).Scan(&aclUntil); err != nil {
		return Current{}, ErrDenied
	}
	var epoch, accountFloor, deviceFloor, incarnation int64
	if err := tx.QueryRowContext(ctx, `SELECT security_epoch FROM public.managed_support_status_epoch
	 WHERE singleton FOR SHARE`).Scan(&epoch); err != nil {
		return Current{}, ErrDenied
	}
	// Triggers publish floors and incarnation transactionally with the
	// original rows already locked above.
	if err := tx.QueryRowContext(ctx, `SELECT a.floor,d.floor,g.incarnation
	 FROM public.managed_support_status_account_floors a,public.managed_support_status_device_floors d,
	  public.managed_support_status_grant_incarnations g
	 WHERE a.owner=$1 AND d.device=$2 AND g.actor=$3 AND g.action='support.status.request'
	   AND g.target_kind='device' AND g.target_id=d.device`, accountID, device, requester).
		Scan(&accountFloor, &deviceFloor, &incarnation); err != nil {
		return Current{}, ErrDenied
	}
	head, err := r.head(ctx)
	if err != nil || head < 1 || head > supportstatus.MaxInteger || head != epoch || ctx.Err() != nil ||
		accountFloor < 1 || deviceFloor < 1 || incarnation < 1 {
		return Current{}, ErrDenied
	}
	at := now.Add(time.Since(start)).UnixMilli()
	until := min(accountUntil, aclUntil)
	if until < 1 || until > supportstatus.MaxInteger/1000 || until*1000 <= at {
		return Current{}, ErrDenied
	}
	return Current{
		KeyThumbprint: key, AuthorizationBinding: identity.Hash([]byte(key + "\x00" + grant)),
		SecurityEpoch: epoch, RevocationFloor: max(accountFloor, deviceFloor),
		RequestGrantIncarnation: incarnation, UntilMs: until * 1000, observedAtMs: at,
	}, nil
}

// Check compares an existing command and immutable admission-sidecar
// incarnation to live authority. A historical read may use this check even
// after command expiry; ordinary transport/permit/retention checks are
// separate responsibilities.
func (r *Reader) Check(ctx context.Context, tx *sql.Tx, command supportstatus.Command,
	requester string, admittedIncarnation int64, now time.Time) (Current, error) {
	if command.Validate() != nil || admittedIncarnation < 1 {
		return Current{}, ErrDenied
	}
	current, err := r.Read(ctx, tx, command.TargetDevice, requester, now)
	if err != nil || current.KeyThumbprint != command.KeyThumbprint ||
		current.AuthorizationBinding != command.AuthorizationBinding || current.SecurityEpoch != command.SecurityEpoch ||
		current.RevocationFloor != command.RevocationFloor || current.RequestGrantIncarnation != admittedIncarnation {
		return Current{}, ErrDenied
	}
	return current, nil
}
