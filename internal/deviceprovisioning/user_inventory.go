package deviceprovisioning

import (
	"context"
	"regexp"
	"strings"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
)

type UserSummary struct {
	Owner string `json:"owner"`
}

type UserInventory struct {
	Users        []UserSummary `json:"users"`
	Next         string        `json:"next"`
	ObservedAtMs int64         `json:"observedAtMs"`
}

func (UserSummary) String() string     { return "UserSummary([redacted])" }
func (UserSummary) GoString() string   { return "UserSummary([redacted])" }
func (UserInventory) String() string   { return "UserInventory([redacted])" }
func (UserInventory) GoString() string { return "UserInventory([redacted])" }

// enrollment.Owner is an unpadded base64url SHA-256 digest. The final two
// bits must be zero, including for stored IDs filtered before pagination.
const inventoryOwnerPattern = `^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$`

var inventoryOwnerID = regexp.MustCompile(inventoryOwnerPattern)

const inventoryUserGrant = `JOIN LATERAL (SELECT expires FROM catalog_acl WHERE actor=$1
	    AND action IN ('configuration.drafts.read','*') AND target_kind IN ('user','*')
	    AND target_id IN (a.owner,'*') AND expires>$3 ORDER BY expires DESC LIMIT 1 FOR SHARE) u ON true`

// A user is visible only while both the user grant and at least one device
// card grant are live. The device query repeats both checks on each page.
func (c *ConfigurationControl) userInventory(ctx context.Context, actor, after, prefix, request string, until int64, now time.Time) (UserInventory, error) {
	started := time.Now()
	return c.userInventoryAt(ctx, actor, after, prefix, request, until, now, func() time.Time { return now.Add(time.Since(started)) })
}

func (c *ConfigurationControl) userInventoryAt(ctx context.Context, actor, after, prefix, request string, until int64, now time.Time, current func() time.Time) (UserInventory, error) {
	if ctx == nil || c == nil || c.Store == nil || c.Store.DB == nil || current == nil {
		return UserInventory{}, enrollment.ErrUnavailable
	}
	if !configurationObjectID.MatchString(actor) || after != "" && !inventoryOwnerID.MatchString(after) ||
		len(prefix) > 43 || prefix != "" && !configurationObjectID.MatchString(prefix) ||
		!configurationRequestID.MatchString(request) || now.Unix() >= until {
		return UserInventory{}, enrollment.ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tx, err := c.Store.DB.BeginTx(ctx, nil)
	if err != nil {
		return UserInventory{}, enrollment.ErrUnavailable
	}
	defer tx.Rollback()

	args := []any{actor, after, current().Unix()}
	var prefixClause string
	if prefix != "" {
		folded := strings.ToLower(prefix)
		prefixClause = ` AND lower(a.owner COLLATE "C") >= $4 AND lower(a.owner COLLATE "C") < $5`
		args = append(args, folded, folded+"\x7f")
	}
	// Pick one eligible device per account, locking that device and both ACL
	// rows. An account's other devices cannot consume additional page slots.
	rows, err := tx.QueryContext(ctx, `SELECT a.owner,a.valid_until,u.expires,visible.expires
	  FROM identity_accounts a
	  `+inventoryUserGrant+`
	  JOIN LATERAL (SELECT g.expires FROM identity_devices d
	    `+inventoryDeviceGrant+`
	    WHERE d.owner=a.owner AND d.active AND d.approved
	    ORDER BY d.id COLLATE "C" LIMIT 1 FOR SHARE OF d) visible ON true
	  WHERE a.enabled AND a.valid_until>$3
	    AND a.owner COLLATE "C" ~ '`+inventoryOwnerPattern+`'
	    AND a.owner COLLATE "C">$2 COLLATE "C"`+prefixClause+`
	  ORDER BY a.owner COLLATE "C" LIMIT 33 FOR SHARE OF a`, args...)
	if err != nil {
		return UserInventory{}, enrollment.ErrUnavailable
	}
	defer rows.Close()
	result := UserInventory{Users: []UserSummary{}, ObservedAtMs: now.UnixMilli()}
	for rows.Next() {
		var row UserSummary
		var accountUntil, userUntil, deviceUntil int64
		if err = rows.Scan(&row.Owner, &accountUntil, &userUntil, &deviceUntil); err != nil || !inventoryOwnerID.MatchString(row.Owner) {
			return UserInventory{}, enrollment.ErrUnavailable
		}
		until = min(until, accountUntil, userUntil, deviceUntil)
		result.Users = append(result.Users, row)
	}
	if rows.Err() != nil {
		return UserInventory{}, enrollment.ErrUnavailable
	}
	rows.Close()
	if current().Unix() >= until {
		return UserInventory{}, enrollment.ErrDenied
	}
	if len(result.Users) > 32 {
		result.Users = result.Users[:32]
		result.Next = result.Users[31].Owner
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO catalog_audit(actor,action,target,request_id,observed_at,before_hash,after_hash,outcome)
	  VALUES($1,'configuration.users.list','users',$2,$3,'','','read')`, actor, request, current().Unix()); err != nil {
		return UserInventory{}, enrollment.ErrUnavailable
	}
	if current().Unix() >= until {
		return UserInventory{}, enrollment.ErrDenied
	}
	if err = tx.Commit(); err != nil {
		return UserInventory{}, enrollment.ErrUnavailable
	}
	if current().Unix() >= until {
		return UserInventory{}, enrollment.ErrDenied
	}
	return result, nil
}
