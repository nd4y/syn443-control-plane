package main

import (
	"context"
	"encoding/base64"
	"errors"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/netbirdapi"
)

type provider interface {
	CreateOneOff(context.Context, string, []string, time.Time) (netbirdapi.SetupKey, error)
	FindOperation(context.Context, string) ([]netbirdapi.SetupKey, error)
	InspectOwned(context.Context, string, string) (netbirdapi.SetupKey, error)
	DisableOwned(context.Context, string, string) (netbirdapi.SetupKey, error)
	FindOwnedPeer(context.Context, string, string, time.Time, time.Time) (netbirdapi.PeerOwnership, error)
	RevokeVerifiedPeer(context.Context, netbirdapi.PeerOwnership) error
	RevokeOwned(context.Context, string, string) error
	Close()
}
type providerFactory func(account, token string) (provider, error)

var identifier = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

func validOwner(value ownerInput) bool {
	tag, err := base64.RawURLEncoding.DecodeString(value.OperationTag)
	if value.SchemaVersion != 1 || !identifier.MatchString(value.AccountID) || err != nil || len(tag) != 32 || base64.RawURLEncoding.EncodeToString(tag) != value.OperationTag || len(value.Token) < 16 || len(value.Token) > 4096 || strings.IndexFunc(value.Token, func(r rune) bool { return r < 33 || r > 126 }) >= 0 || len(value.Groups) < 1 || len(value.Groups) > 16 {
		return false
	}
	seen := map[string]bool{}
	for _, group := range value.Groups {
		if !identifier.MatchString(group) || seen[group] {
			return false
		}
		seen[group] = true
	}
	if value.Mode == "resume_fixture" {
		return identifier.MatchString(value.SetupKeyID) && identifier.MatchString(value.ExpectedPeerID) && value.DispatchAtMs > 0 && value.DispatchAtMs <= 9007199254740991
	}
	if value.Mode != "" || value.SetupKeyID != "" || value.ExpectedPeerID != "" || value.DispatchAtMs != 0 {
		return false
	}
	return true
}

func validCommand(value command) bool {
	if value.Action == "reconcile" {
		return identifier.MatchString(value.ExpectedPeerID)
	}
	return !value.expectedPresent && value.ExpectedPeerID == "" && slices.Contains([]string{"prepare", "disable", "delete-peer", "delete-key"}, value.Action)
}

type session struct {
	client                               provider
	owner                                ownerInput
	now                                  func() time.Time
	phase                                string
	attempted, created, blocked, unknown bool
	recovery, recovered                  bool
	recoveryUntil                        time.Time
	key                                  netbirdapi.SetupKey
	start, end                           time.Time
	expected                             string
	proof                                netbirdapi.PeerOwnership
}

func localFailure(stage, code string) reply { return reply{Stage: stage, Code: code} }
func closedFailure(stage string, err error) reply {
	value := reply{Stage: stage, Code: "adapter_failure"}
	if errors.Is(err, errHostedRuntime) {
		value.Code = "hosted_execution_refused"
		return value
	}
	var failure *netbirdapi.Error
	if errors.As(err, &failure) {
		value.OutcomeUnknown = failure.OutcomeUnknown
		if slices.Contains([]string{"invalid_config", "invalid_network_grant", "invalid_operation", "cancelled", "busy", "provider_unavailable", "unexpected_response", "not_found", "access_denied", "rate_limited", "response_limit", "invalid_response", "account_mismatch", "ownership_mismatch", "revocation_response_mismatch", "create_response_mismatch", "audit_unavailable", "invalid_audit", "audit_limit", "ownership_ambiguous", "ownership_unavailable", "peer_identity_mismatch", "invalid_ownership"}, failure.Code) {
			value.Code = failure.Code
		}
	}
	return value
}
func (s *session) failed(stage string, err error) reply {
	result := closedFailure(stage, err)
	if result.OutcomeUnknown {
		s.blocked, s.unknown = true, true
	}
	return result
}
func (s *session) ownedKey(key netbirdapi.SetupKey) bool {
	if s.key.ID != "" && (key.ID != s.key.ID || !s.matchesKeyExpiry(key.Expires)) {
		return false
	}
	groups, expected := append([]string(nil), key.Groups...), append([]string(nil), s.owner.Groups...)
	slices.Sort(groups)
	slices.Sort(expected)
	return key.ID != "" && key.Name == "syn443-"+s.owner.OperationTag && key.Type == "one-off" && key.UsageLimit == 1 && key.UsedTimes >= s.key.UsedTimes && key.UsedTimes <= 1 && slices.Equal(groups, expected)
}

func (s *session) matchesKeyExpiry(actual time.Time) bool {
	expected := s.key.Expires
	// CREATE can return its in-memory timestamp. A subsequent LIST can return
	// the same value truncated by PostgreSQL. The first owned read replaces
	// the CREATE value, and reconciled or recovered sessions compare exactly.
	return actual.Equal(expected) || s.phase == "created" && actual.Equal(expected.Truncate(time.Microsecond))
}
func sameProof(a, b netbirdapi.PeerOwnership) bool {
	return a.ResourceID == b.ResourceID && a.AccountID == b.AccountID && a.PeerID == b.PeerID && a.SetupKeyID == b.SetupKeyID && a.OperationName == b.OperationName && a.EventID == b.EventID && a.RegisteredAt.Equal(b.RegisteredAt) && a.CreatedAt.Equal(b.CreatedAt)
}
func (s *session) freshPeer(ctx context.Context) (netbirdapi.PeerOwnership, error) {
	end := s.end
	if end.IsZero() {
		end = s.now()
	}
	proof, err := s.client.FindOwnedPeer(ctx, s.owner.OperationTag, s.key.ID, s.start, end)
	if err != nil {
		return proof, err
	}
	if proof.ResourceID != resourceID || proof.AccountID != s.owner.AccountID || proof.PeerID != s.expected || proof.SetupKeyID != s.key.ID || proof.OperationName != "syn443-"+s.owner.OperationTag || proof.EventID == "" || proof.RegisteredAt.IsZero() || proof.CreatedAt.IsZero() || s.proof.PeerID != "" && !sameProof(proof, s.proof) {
		return netbirdapi.PeerOwnership{}, &netbirdapi.Error{Code: "ownership_mismatch"}
	}
	if s.end.IsZero() {
		s.end = end
	}
	return proof, nil
}

func (s *session) step(ctx context.Context, request command) reply {
	stage := request.Action
	if ctx.Err() != nil {
		return localFailure(stage, "session_expired")
	}
	if s.recovery {
		if stage == "prepare" {
			return localFailure(stage, "fixture_prepare_forbidden")
		}
		current := s.now()
		if current.Before(s.start) || !current.Before(s.recoveryUntil) {
			return localFailure(stage, "fixture_resume_expired")
		}
		bounded, cancel := context.WithTimeout(ctx, s.recoveryUntil.Sub(current))
		defer cancel()
		ctx = bounded
	}
	if s.blocked && stage != "reconcile" {
		return reply{Stage: stage, Code: "mutations_blocked", OutcomeUnknown: s.unknown}
	}
	switch stage {
	case "prepare":
		if s.attempted {
			return localFailure(stage, "prepare_already_attempted")
		}
		s.attempted = true
		keys, err := s.client.FindOperation(ctx, s.owner.OperationTag)
		if err != nil {
			return s.failed(stage, err)
		}
		if len(keys) != 0 {
			s.blocked = true
			return localFailure(stage, "operation_exists")
		}
		s.start = s.now()
		key, err := s.client.CreateOneOff(ctx, s.owner.OperationTag, s.owner.Groups, s.start)
		if err != nil {
			return s.failed(stage, err)
		}
		if !s.ownedKey(key) || key.Secret == "" {
			s.blocked, s.unknown = true, true
			return reply{Stage: stage, Code: "invalid_created_key", OutcomeUnknown: true}
		}
		secret := key.Secret
		key.Secret = ""
		s.key, s.created, s.phase = key, true, "created"
		return reply{Stage: stage, OK: true, Code: "created", SetupKey: secret, SetupKeyID: key.ID}
	case "reconcile":
		if !s.attempted || s.start.IsZero() {
			return localFailure(stage, "prepare_required")
		}
		if s.expected != "" && s.expected != request.ExpectedPeerID {
			s.blocked = true
			return localFailure(stage, "peer_substitution")
		}
		s.expected = request.ExpectedPeerID
		keys, err := s.client.FindOperation(ctx, s.owner.OperationTag)
		if err != nil {
			return s.failed(stage, err)
		}
		if len(keys) != 1 || !s.ownedKey(keys[0]) {
			return localFailure(stage, "key_reconciliation_failed")
		}
		s.key = keys[0]
		s.key.Secret = ""
		if s.key.UsedTimes != 1 {
			return localFailure(stage, "usage_not_confirmed")
		}
		proof, err := s.freshPeer(ctx)
		if err != nil {
			return s.failed(stage, err)
		}
		s.proof = proof
		if s.phase == "created" {
			s.phase = "reconciled"
		}
		return reply{Stage: stage, OK: true, Code: "owned", PeerOwned: true, OutcomeUnknown: s.unknown}
	case "disable":
		if !(s.created || s.recovered) || s.phase != "reconciled" {
			return localFailure(stage, "reconcile_required")
		}
		if _, err := s.freshPeer(ctx); err != nil {
			return s.failed(stage, err)
		}
		key, err := s.client.DisableOwned(ctx, s.owner.OperationTag, s.key.ID)
		if err != nil {
			return s.failed(stage, err)
		}
		if !s.ownedKey(key) || !key.Revoked || key.Valid || key.UsedTimes != 1 {
			s.blocked, s.unknown = true, true
			return reply{Stage: stage, Code: "invalid_disabled_key", OutcomeUnknown: true}
		}
		s.key, s.phase = key, "disabled"
		s.key.Secret = ""
		return reply{Stage: stage, OK: true, Code: "disabled", KeyDisabled: true}
	case "delete-peer":
		if !(s.created || s.recovered) || s.phase != "disabled" {
			return localFailure(stage, "disable_required")
		}
		key, err := s.client.InspectOwned(ctx, s.owner.OperationTag, s.key.ID)
		if err != nil {
			return s.failed(stage, err)
		}
		if !s.ownedKey(key) || !key.Revoked || key.Valid || key.UsedTimes != 1 {
			return localFailure(stage, "key_changed")
		}
		proof, err := s.freshPeer(ctx)
		if err != nil {
			return s.failed(stage, err)
		}
		if err = s.client.RevokeVerifiedPeer(ctx, proof); err != nil {
			return s.failed(stage, err)
		}
		s.phase = "peer_delete_acknowledged"
		return reply{Stage: stage, OK: true, Code: "peer_delete_acknowledged", PeerDeleteAcknowledged: true}
	case "delete-key":
		if !(s.created || s.recovered) || s.phase != "peer_delete_acknowledged" {
			return localFailure(stage, "peer_delete_required")
		}
		if err := s.client.RevokeOwned(ctx, s.owner.OperationTag, s.key.ID); err != nil {
			return s.failed(stage, err)
		}
		s.phase = "done"
		return reply{Stage: stage, OK: true, Code: "key_delete_acknowledged", KeyDeleteAcknowledged: true}
	default:
		return localFailure("input", "invalid_command")
	}
}
