package catalog

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
)

const advisoryResetAction = "route.health.advisory-reset.authorize"
const advisoryResetLedger = "system:route-health-advisory-reset:v1"
const advisoryResetLedgerLimit = 256
const advisoryResetMaxBody = 1024
const advisoryResetTTL = 30 * time.Second

type advisoryResetAuthorization struct {
	Device        string `json:"device"`
	Jkt           string `json:"jkt"`
	ContextDigest string `json:"contextDigest"`
	Nonce         string `json:"nonce"`
	BodyHash      string `json:"bodyHash"`
	IssuedAtMs    int64  `json:"issuedAtMs"`
	ExpiresAtMs   int64  `json:"expiresAtMs"`
}

func (advisoryResetAuthorization) String() string   { return "AdvisoryResetAuthorization([redacted])" }
func (advisoryResetAuthorization) GoString() string { return "AdvisoryResetAuthorization([redacted])" }

func advisoryResetDigest(text string) bool {
	raw, err := base64.RawURLEncoding.Strict().DecodeString(text)
	return err == nil && len(raw) == 32 && base64.RawURLEncoding.EncodeToString(raw) == text
}

func (a *API) authorizeAdvisoryReset(ctx context.Context, actor Actor, action Action, bodyHash string, now time.Time) (advisoryResetAuthorization, error) {
	var fields map[string]json.RawMessage
	var out advisoryResetAuthorization
	if action.Version != 1 || action.Action != advisoryResetAction ||
		identity.Decode(action.Payload, &fields, true) != nil || len(fields) != 3 ||
		identity.Decode(fields["id"], &out.Device, true) != nil || len(out.Device) > 64 || !identifier.MatchString(out.Device) ||
		identity.Decode(fields["jkt"], &out.Jkt, true) != nil || !advisoryResetDigest(out.Jkt) ||
		identity.Decode(fields["contextDigest"], &out.ContextDigest, true) != nil || !advisoryResetDigest(out.ContextDigest) ||
		!advisoryResetDigest(action.RequestID) || !advisoryResetDigest(bodyHash) {
		return advisoryResetAuthorization{}, ErrInvalid
	}
	started := time.Now()
	current := func() time.Time {
		at := now.Add(time.Since(started))
		if wall := a.Clock(); wall.After(at) {
			return wall
		}
		return at
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tx, err := a.Store.DB.BeginTx(ctx, nil)
	if err != nil {
		return advisoryResetAuthorization{}, ErrUnavailable
	}
	defer tx.Rollback()
	// The existing publication writer owns issuance and updates to these
	// columns. Follow its account-before-device lock order using the existing
	// control-role lock guards.
	var owner string
	err = tx.QueryRowContext(ctx, `SELECT a.owner FROM identity_devices d JOIN identity_accounts a ON a.owner=d.owner
	  WHERE d.id=$1 AND d.jkt=$2 AND d.active AND d.approved AND a.enabled FOR SHARE OF a`,
		out.Device, out.Jkt).Scan(&owner)
	if errors.Is(err, sql.ErrNoRows) {
		return advisoryResetAuthorization{}, ErrDenied
	}
	if err != nil {
		return advisoryResetAuthorization{}, ErrUnavailable
	}
	var authorityUntil int64
	err = tx.QueryRowContext(ctx, `SELECT LEAST(a.valid_until,d.offline_until,g.expires)
	  FROM identity_devices d JOIN identity_accounts a ON a.owner=d.owner
	  JOIN catalog_acl g ON g.actor=$1 AND g.action=$2 AND g.target_kind='device' AND g.target_id=d.id
	  WHERE d.id=$3 AND d.jkt=$4 AND a.owner=$6 AND d.active AND d.approved AND a.enabled
	    AND a.grant_hash<>'' AND d.publication_grant_hash=a.grant_hash
	    AND d.revision>0 AND octet_length(d.publication)>0
	    AND a.valid_until>$5 AND d.offline_until>$5 AND g.expires>$5
	  FOR SHARE OF d,g`, actor.ID, advisoryResetAction, out.Device, out.Jkt, current().Unix(), owner).Scan(&authorityUntil)
	if errors.Is(err, sql.ErrNoRows) {
		return advisoryResetAuthorization{}, ErrDenied
	}
	if err != nil {
		return advisoryResetAuthorization{}, ErrUnavailable
	}
	at := current().Unix()
	if min(authorityUntil, actor.SessionUntil) <= at {
		return advisoryResetAuthorization{}, ErrDenied
	}
	if actor.MFAUntil <= at {
		return advisoryResetAuthorization{}, ErrReauthentication
	}
	authorityUntil = min(authorityUntil, actor.SessionUntil, actor.MFAUntil)
	// Keycloak actors are base64url digests and cannot enter this reserved
	// namespace. Scope pruning and quotas to both the namespace and action.
	if _, err = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, advisoryResetLedger); err != nil {
		return advisoryResetAuthorization{}, ErrUnavailable
	}
	issued := current()
	if issued.Unix() >= authorityUntil {
		return advisoryResetAuthorization{}, ErrDenied
	}
	if _, err = tx.ExecContext(ctx, `DELETE FROM catalog_operations WHERE actor=$1 AND action=$2 AND expires<=$3`,
		advisoryResetLedger, advisoryResetAction, issued.Unix()); err != nil {
		return advisoryResetAuthorization{}, ErrUnavailable
	}
	reservation := identity.Hash([]byte(advisoryResetLedger + "\x00" + action.RequestID))
	var count int
	var used bool
	if err = tx.QueryRowContext(ctx, `SELECT count(*),COALESCE(bool_or(request_id=$3),false)
	  FROM catalog_operations WHERE actor=$1 AND action=$2`, advisoryResetLedger, advisoryResetAction, reservation).
		Scan(&count, &used); err != nil {
		return advisoryResetAuthorization{}, ErrUnavailable
	}
	if used {
		return advisoryResetAuthorization{}, ErrConflict
	}
	if count >= advisoryResetLedgerLimit {
		return advisoryResetAuthorization{}, ErrQuota
	}
	// Keep only a spent-nonce reservation. The capability exists in the
	// single live response and cannot be retrieved from operation history.
	if err = a.Store.recordOperation(ctx, tx, advisoryResetLedger, reservation, advisoryResetAction, out.Device, bodyHash, struct{}{}, issued.Unix()); err != nil {
		return advisoryResetAuthorization{}, ErrUnavailable
	}
	if err = audit(ctx, tx, actor.ID, advisoryResetAction, out.Device, reservation, "", "", "authorized", issued.Unix()); err != nil {
		return advisoryResetAuthorization{}, ErrUnavailable
	}
	out.Nonce, out.BodyHash = action.RequestID, bodyHash
	out.IssuedAtMs = issued.UnixMilli()
	out.ExpiresAtMs = min(issued.Add(advisoryResetTTL).UnixMilli(), time.Unix(authorityUntil, 0).UnixMilli())
	if current().UnixMilli() >= out.ExpiresAtMs {
		return advisoryResetAuthorization{}, ErrDenied
	}
	if err = tx.Commit(); err != nil {
		return advisoryResetAuthorization{}, ErrUnavailable
	}
	if current().UnixMilli() >= out.ExpiresAtMs {
		return advisoryResetAuthorization{}, ErrDenied
	}
	return out, nil
}
