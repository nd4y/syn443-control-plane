package main

import (
	"context"
	"slices"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/netbirdapi"
)

const fixtureResumeLifetime = time.Hour

func sameCurrentKey(a, b netbirdapi.SetupKey) bool {
	groups, other := append([]string(nil), a.Groups...), append([]string(nil), b.Groups...)
	slices.Sort(groups)
	slices.Sort(other)
	return a.ID == b.ID && a.Name == b.Name && a.Type == b.Type && a.UsageLimit == b.UsageLimit && a.UsedTimes == b.UsedTimes && a.Valid == b.Valid && a.Revoked == b.Revoked && a.Expires.Equal(b.Expires) && slices.Equal(groups, other) && a.Secret == "" && b.Secret == ""
}

// Only this temporary owner verifier can resume its already-issued fixture.
// IDs supplied by the caller restrict fresh provider evidence; they are never
// a replacement for account, opaque operation, key tuple or audit ownership.
// There is no CreateOneOff path and no durable production broker admission.
func (s *session) resumeFixture(ctx context.Context) reply {
	s.recovery, s.attempted = true, true
	s.start = time.UnixMilli(s.owner.DispatchAtMs).UTC()
	s.recoveryUntil = s.start.Add(fixtureResumeLifetime)
	current := s.now()
	if current.Before(s.start) || !current.Before(s.recoveryUntil) {
		return localFailure("recovery", "fixture_resume_expired")
	}
	bounded, cancel := context.WithTimeout(ctx, s.recoveryUntil.Sub(current))
	defer cancel()
	ctx = bounded
	s.end = current
	s.expected = s.owner.ExpectedPeerID
	keys, err := s.client.FindOperation(ctx, s.owner.OperationTag)
	if err != nil {
		return s.failed("recovery", err)
	}
	if len(keys) != 1 || keys[0].ID != s.owner.SetupKeyID || !s.ownedKey(keys[0]) || keys[0].UsedTimes != 1 {
		return localFailure("recovery", "fixture_key_mismatch")
	}
	key, err := s.client.InspectOwned(ctx, s.owner.OperationTag, s.owner.SetupKeyID)
	if err != nil {
		return s.failed("recovery", err)
	}
	if !sameCurrentKey(keys[0], key) || key.Expires.Before(s.start.Add(23*time.Hour)) || key.Expires.After(s.start.Add(25*time.Hour)) {
		return localFailure("recovery", "fixture_key_mismatch")
	}
	s.key = key
	proof, err := s.freshPeer(ctx)
	if err != nil {
		return s.failed("recovery", err)
	}
	current = s.now()
	if ctx.Err() != nil || current.Before(s.start) || !current.Before(s.recoveryUntil) {
		return localFailure("recovery", "fixture_resume_expired")
	}
	s.proof, s.recovered, s.phase = proof, true, "reconciled"
	return reply{Stage: "ready", OK: true, Code: "fixture_reconciled", PeerOwned: true}
}
