package supportdiagnosticstore

import (
	"context"
	"database/sql"
	"strconv"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/nd4y/syn443-control-plane/internal/supportdiagnostic"
	"github.com/nd4y/syn443-control-plane/internal/supportdiagnostic/contract"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
)

type authority struct {
	live     contract.LiveBinding
	operator contract.OperatorBinding
}

func (s *Store) authorize(ctx context.Context, tx *sql.Tx, c Check, at time.Time) (authority, error) {
	current := advancing(at)
	until, err := s.guard.Revalidate(ctx, tx, c, current())
	if err != nil || !stamp(until) || ctx.Err() != nil {
		return authority{}, ErrDenied
	}
	var ownerID, actualOwner, key, grant string
	var enabled, active, approved bool
	var accountUntil, aclUntil, epoch, accountFloor, deviceFloor, incarnation int64
	if tx.QueryRowContext(ctx, `SELECT owner FROM public.identity_devices WHERE id=$1`, c.Command.TargetDevice).Scan(&ownerID) != nil {
		return authority{}, ErrDenied
	}
	if tx.QueryRowContext(ctx, `SELECT enabled,valid_until,grant_hash FROM public.identity_accounts WHERE owner=$1 FOR SHARE`, ownerID).Scan(&enabled, &accountUntil, &grant) != nil || !enabled || !digest(grant) {
		return authority{}, ErrDenied
	}
	if tx.QueryRowContext(ctx, `SELECT owner,jkt,active,approved FROM public.identity_devices WHERE id=$1 FOR SHARE`, c.Command.TargetDevice).Scan(&actualOwner, &key, &active, &approved) != nil || actualOwner != ownerID || !active || !approved || !digest(key) {
		return authority{}, ErrDenied
	}
	if tx.QueryRowContext(ctx, `SELECT expires FROM public.catalog_acl WHERE actor=$1 AND action='support.route-diagnostic.request' AND target_kind='device' AND target_id=$2 FOR SHARE`, c.RequestedBy, c.Command.TargetDevice).Scan(&aclUntil) != nil {
		return authority{}, ErrDenied
	}
	if tx.QueryRowContext(ctx, `SELECT security_epoch FROM public.managed_support_status_epoch WHERE singleton FOR SHARE`).Scan(&epoch) != nil {
		return authority{}, ErrDenied
	}
	if tx.QueryRowContext(ctx, `SELECT a.floor,d.floor,g.incarnation FROM public.managed_support_status_account_floors a,
 public.managed_support_status_device_floors d,public.managed_support_route_diagnostic_incarnations g
 WHERE a.owner=$1 AND d.device=$2 AND g.actor=$3 AND g.action='support.route-diagnostic.request' AND g.target_kind='device' AND g.target_id=d.device FOR SHARE OF a,d,g`, ownerID, c.Command.TargetDevice, c.RequestedBy).Scan(&accountFloor, &deviceFloor, &incarnation) != nil {
		return authority{}, ErrDenied
	}
	bounded, cancel := context.WithTimeout(ctx, 2*time.Second)
	head, err := s.head(bounded)
	headErr := bounded.Err()
	cancel()
	if err != nil || headErr != nil || ctx.Err() != nil || !stamp(head) || head != epoch || !stamp(accountFloor) || !stamp(deviceFloor) || !stamp(incarnation) ||
		accountUntil < 1 || accountUntil > contract.MaxInteger/1000 || aclUntil < 1 || aclUntil > contract.MaxInteger/1000 ||
		(c.GrantIncarnation != 0 && c.GrantIncarnation != incarnation) {
		return authority{}, ErrDenied
	}
	bound := supportstatus.ReconnectBinding{TargetDevice: c.Command.TargetDevice, KeyThumbprint: key, AuthorizationBinding: identity.Hash([]byte(key + "\x00" + grant)),
		SecurityEpoch: epoch, RevocationFloor: max(accountFloor, deviceFloor), UntilMs: min(until, accountUntil*1000, aclUntil*1000)}
	if bound.KeyThumbprint != c.Command.KeyThumbprint || bound.AuthorizationBinding != c.Command.AuthorizationBinding || bound.SecurityEpoch != c.Command.SecurityEpoch || bound.RevocationFloor != c.Command.RevocationFloor || current().UnixMilli() >= bound.UntilMs {
		return authority{}, ErrDenied
	}
	live, err := s.activeRoute(ctx, tx, c.Command, ownerID, grant, bound, current())
	if err != nil {
		return authority{}, err
	}
	return authority{live: live, operator: contract.OperatorBinding{RequesterHash: c.RequestedBy, GrantIncarnation: incarnation, UntilMs: live.UntilMs}}, nil
}

// Mirrors the existing active support policy lock/AEAD/activation predicates,
// then invokes the route-specific verifier. No request-supplied ActivePolicy,
// unsigned engine JSON or mere revision equality can establish this binding.
func (s *Store) activeRoute(ctx context.Context, tx *sql.Tx, c contract.Command, ownerID, grant string, bound supportstatus.ReconnectBinding, at time.Time) (contract.LiveBinding, error) {
	current := advancing(at)
	var encrypted []byte
	var offline, reported, generation, active, received int64
	var envelopeHash, outcome string
	err := tx.QueryRowContext(ctx, `SELECT CASE WHEN octet_length(d.publication) BETWEEN 1 AND $6 THEN d.publication ELSE NULL END,
 d.offline_until,r.policy_revision,r.envelope_hash,r.activation_generation,r.outcome,r.active_policy_revision,r.received_at_ms
 FROM public.identity_devices d JOIN public.identity_policy_activation r ON r.device=d.id
 WHERE d.id=$1 AND d.owner=$2 AND d.jkt=$3 AND d.active AND d.approved AND d.publication_grant_hash=$4 AND d.revision=$5 FOR SHARE OF d,r`,
		c.TargetDevice, ownerID, c.KeyThumbprint, grant, c.RouteRef.PolicyRevision, policy.MaxBundle+64).Scan(&encrypted, &offline, &reported, &envelopeHash, &generation, &outcome, &active, &received)
	defer clear(encrypted)
	if err != nil || len(encrypted) == 0 || offline < 1 || offline > contract.MaxInteger/1000 || reported != c.RouteRef.PolicyRevision || active != reported ||
		(outcome != "committed" && outcome != "degraded") || !stamp(generation) || !stamp(received) || received > current().UnixMilli() {
		return contract.LiveBinding{}, ErrDenied
	}
	envelope, err := s.opener.Open(encrypted, "publication/v1/"+c.TargetDevice+"/"+strconv.FormatInt(c.RouteRef.PolicyRevision, 10))
	if err != nil {
		return contract.LiveBinding{}, ErrDenied
	}
	defer clear(envelope)
	if identity.Hash(envelope) != envelopeHash {
		return contract.LiveBinding{}, ErrDenied
	}
	p, err := policy.VerifyBound(string(envelope), s.policyRoots, c.TargetDevice, c.KeyThumbprint, current())
	if err != nil || p.Operation != "configure" || p.Revision != c.RouteRef.PolicyRevision || p.ContentHash != c.RouteRef.ContentHash || offline != p.OfflineUntilMs/1000 || received < p.NotBeforeMs {
		return contract.LiveBinding{}, ErrDenied
	}
	bound.UntilMs = min(bound.UntilMs, offline*1000)
	live, err := supportdiagnostic.VerifyActiveRouteForPermit(string(envelope), s.policyRoots, supportdiagnostic.ActivePolicy{DeviceID: c.TargetDevice, KeyThumbprint: c.KeyThumbprint, Revision: active, ContentHash: p.ContentHash}, c, bound, current())
	if err != nil || ctx.Err() != nil {
		return contract.LiveBinding{}, ErrDenied
	}
	return live, nil
}

func pendingLock(ctx context.Context, tx *sql.Tx, device string) error {
	_, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "support-route-diagnostic/device/"+device)
	if err != nil {
		return ErrUnavailable
	}
	return nil
}
func pendingAvailable(ctx context.Context, tx *sql.Tx, c contract.Command, at time.Time) error {
	var full bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM public.managed_support_route_diagnostic_commands c
 JOIN public.catalog_acl g ON g.actor=c.requested_by AND g.action='support.route-diagnostic.request' AND g.target_kind='device' AND g.target_id=c.device
 JOIN public.managed_support_route_diagnostic_incarnations i ON (i.actor,i.action,i.target_kind,i.target_id)=(g.actor,g.action,g.target_kind,g.target_id) AND i.incarnation=c.request_grant_incarnation
 LEFT JOIN public.managed_support_route_diagnostic_approvals a ON a.command_id=c.id
 LEFT JOIN public.managed_support_route_diagnostic_permits p ON p.command_id=c.id
 WHERE c.device=$1 AND c.state='requested' AND c.expires_at_ms>$2 AND g.expires>$2/1000
 AND(c.admission_until_ms IS NULL OR c.admission_until_ms>$2)
 AND (a.command_id IS NULL OR a.expires_at_ms>$2) AND(p.command_id IS NULL OR p.expires_at_ms>$2)
 AND convert_from(c.command,'UTF8')::jsonb->>'keyThumbprint'=$3
 AND convert_from(c.command,'UTF8')::jsonb->>'authorizationBinding'=$4
 AND convert_from(c.command,'UTF8')::jsonb->>'securityEpoch'=$5::bigint::text
 AND convert_from(c.command,'UTF8')::jsonb->>'revocationFloor'=$6::bigint::text
 AND convert_from(c.route_ref,'UTF8')::jsonb->>'policyRevision'=$7::bigint::text
 AND convert_from(c.route_ref,'UTF8')::jsonb->>'contentHash'=$8)`, c.TargetDevice, at.UnixMilli(), c.KeyThumbprint, c.AuthorizationBinding, c.SecurityEpoch, c.RevocationFloor, c.RouteRef.PolicyRevision, c.RouteRef.ContentHash).Scan(&full)
	if err != nil {
		return ErrUnavailable
	}
	if full {
		return ErrConflict
	}
	return nil
}
