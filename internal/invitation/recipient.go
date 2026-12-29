package invitation

import (
	"context"
	"database/sql"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/bootstrap"
	"github.com/nd4y/syn443-control-plane/internal/identity"
)

// RecipientRequest identifies exactly one account. First enrollment must
// not depend on device inventory, a configuration preview or a prior issue.
type RecipientRequest struct {
	Owner string `json:"owner"`
}

type Recipient struct {
	Owner             string `json:"owner"`
	GrantHash         string `json:"grantHash"`
	ObservedAt        int64  `json:"observedAt"`
	MaximumExpires    int64  `json:"maximumExpires"`
	ServiceID         string `json:"serviceId"`
	BootstrapRevision int64  `json:"bootstrapRevision"`
}

func (RecipientRequest) String() string   { return "InvitationRecipientRequest([redacted])" }
func (RecipientRequest) GoString() string { return "InvitationRecipientRequest([redacted])" }
func (Recipient) String() string          { return "InvitationRecipient([redacted])" }
func (Recipient) GoString() string        { return "InvitationRecipient([redacted])" }

func recipientOwner(raw []byte) (string, error) {
	// Match the exact field name even when invoked outside the HTTP schema.
	var fields map[string]string
	if identity.Decode(raw, &fields, true) != nil || len(fields) != 1 || !opaque.MatchString(fields["owner"]) {
		return "", ErrDenied
	}
	return fields["owner"], nil
}

// recipient only reads and locks. The response is a short-lived display
// hint. The issue transaction must check all inputs and grants again.
func (s *AdminService) recipient(ctx context.Context, actor, owner string, now time.Time, authorityUntil int64) (Recipient, error) {
	descriptor, _, e := bootstrap.VerifyDescriptor(s.Descriptor, s.Anchor, bootstrap.Floor{}, now)
	if e != nil || !opaque.MatchString(actor) || !opaque.MatchString(owner) {
		return Recipient{}, ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tx, e := s.Store.DB.BeginTx(ctx, nil)
	if e != nil {
		return Recipient{}, ErrUnavailable
	}
	defer tx.Rollback()

	// Check scope before waiting on a user row, then lock the grant in the
	// same account-before-ACL order as issue. A concurrent grant change can
	// only remove access or supply a different, currently sufficient grant.
	const action = "invitations.issue"
	var enabled bool
	var until int64
	var grant string
	e = tx.QueryRowContext(ctx, `SELECT enabled,valid_until,grant_hash FROM identity_accounts
 WHERE owner=$3 AND EXISTS(SELECT 1 FROM catalog_acl WHERE `+invitationScope+`) FOR SHARE`,
		actor, action, owner, now.Unix()).Scan(&enabled, &until, &grant)
	if e == sql.ErrNoRows {
		return Recipient{}, ErrDenied
	}
	if e != nil {
		return Recipient{}, ErrUnavailable
	}
	if !enabled || !opaque.MatchString(grant) {
		return Recipient{}, ErrDenied
	}
	aclUntil, e := lockInvitationGrant(ctx, tx, actor, action, owner, now.Unix())
	if e != nil {
		return Recipient{}, e
	}

	// Sample after both waits. Use the same durable floor and role as the
	// control API. The caller never receives the account or grant deadline.
	var observed int64
	e = tx.QueryRowContext(ctx, `SELECT GREATEST($1::bigint,second,floor(extract(epoch FROM clock_timestamp()))::bigint)
 FROM catalog_clock WHERE id=true`, now.Unix()).Scan(&observed)
	if e != nil {
		return Recipient{}, ErrUnavailable
	}
	if observed <= 0 || observed >= min(authorityUntil, aclUntil, until, descriptor.Expires) {
		return Recipient{}, ErrDenied
	}
	reply := Recipient{
		Owner: owner, GrantHash: grant, ObservedAt: observed,
		MaximumExpires: min(observed+600, until, descriptor.Expires),
		ServiceID:      descriptor.ServiceID, BootstrapRevision: descriptor.Revision,
	}
	if tx.Commit() != nil {
		return Recipient{}, ErrUnavailable
	}
	return reply, nil
}
