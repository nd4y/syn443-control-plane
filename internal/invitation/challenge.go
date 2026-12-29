package invitation

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
)

// ErrReauthentication is still a denial. No issue, approval, code attempt
// or revocation is accepted through this path.
var ErrReauthentication = errors.Join(ErrDenied, errors.New("invitation_reauthentication_required"))

// challenge distinguishes a stale factor from missing authorization only
// after a valid token, bound proof, action and live grant for this owner.
// Never disclose another user's invitation or suggest that MFA adds scope.
func (s *AdminService) challenge(ctx context.Context, actor string, request Envelope, now time.Time, until int64) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var owner, id, action string
	switch request.Action {
	case "invite.recipient.get":
		target, err := recipientOwner(request.Payload)
		if err != nil {
			return err
		}
		owner, action = target, "invitations.issue"
	case "invite.issue":
		var issue IssueRequest
		if identity.Decode(request.Payload, &issue, true) != nil || !opaque.MatchString(issue.Owner) {
			return ErrDenied
		}
		owner, action = issue.Owner, "invitations.issue"
	case "invite.approve":
		var approval Approval
		if identity.Decode(request.Payload, &approval, true) != nil || !opaque.MatchString(approval.ID) {
			return ErrDenied
		}
		id, action = approval.ID, "invitations.approve"
	case "invite.revoke":
		var mutation Mutation
		if identity.Decode(request.Payload, &mutation, true) != nil || !opaque.MatchString(mutation.ID) {
			return ErrDenied
		}
		id, action = mutation.ID, "invitations.revoke"
	default:
		return ErrDenied
	}
	tx, e := s.Store.DB.BeginTx(ctx, nil)
	if e != nil {
		return ErrUnavailable
	}
	defer tx.Rollback()
	if id != "" {
		owner, e = lookupOwner(ctx, tx, id)
		if e != nil {
			return e
		}
	}
	if e = checkWriteAuthority(ctx, tx, actor, action, owner, now, until); e != nil {
		return e
	}
	return ErrReauthentication
}

// Recheck the time after all row/advisory locks and any write waits, before
// committing or returning an earlier link. The signed request time and the
// database clock are both lower bounds. A denied transaction rolls back.
func checkWriteAuthority(ctx context.Context, tx *sql.Tx, actor, action, owner string, now time.Time, until int64) error {
	if e := authorize(ctx, tx, actor, action, owner, now.Unix()); e != nil {
		return e
	}
	var checkedAt int64
	if e := tx.QueryRowContext(ctx, `SELECT GREATEST($1::bigint,floor(extract(epoch FROM clock_timestamp()))::bigint)`, now.Unix()).Scan(&checkedAt); e != nil {
		return ErrUnavailable
	}
	if checkedAt >= until {
		return ErrDenied
	}
	if checkedAt > now.Unix() {
		return authorize(ctx, tx, actor, action, owner, checkedAt)
	}
	return nil
}
