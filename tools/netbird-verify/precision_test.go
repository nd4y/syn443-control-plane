package main

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
)

func persistedFixtureExpiry(t *testing.T, created time.Time) time.Time {
	t.Helper()
	codec := &pgtype.TimestamptzCodec{}
	mapping := pgtype.NewMap()
	value := pgtype.Timestamptz{Time: created, Valid: true}
	plan := codec.PlanEncode(mapping, pgtype.TimestamptzOID, pgtype.BinaryFormatCode, value)
	if plan == nil {
		t.Fatal("timestamp codec unavailable")
	}
	encoded, err := plan.Encode(value, nil)
	if err != nil {
		t.Fatal("timestamp encode failed")
	}
	decoded, err := codec.DecodeValue(mapping, pgtype.TimestamptzOID, pgtype.BinaryFormatCode, encoded)
	persisted, ok := decoded.(time.Time)
	if err != nil || !ok || persisted.Equal(created) || persisted.UnixMilli() != created.UnixMilli() {
		t.Fatal("synthetic persistence distinction missing")
	}
	return persisted
}

func TestOwnerVerifierBindsCanonicalExpiryOnlyFromCreatedKey(t *testing.T) {
	ctx := context.Background()
	created := fixtureNow.Add(24*time.Hour + 900500999*time.Nanosecond)
	persisted := persistedFixtureExpiry(t, created)
	for _, tc := range []struct {
		name   string
		read   time.Time
		accept bool
	}{
		{name: "unmodified", read: created, accept: true},
		{name: "postgres", read: persisted, accept: true},
		{name: "earlier in same millisecond", read: persisted.Add(-time.Microsecond)},
		{name: "later in same millisecond", read: persisted.Add(time.Microsecond)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := fakeClient()
			client.key.Expires = created
			now := fixtureNow
			state := session{client: client, owner: fixtureOwner(), now: func() time.Time { return now }}
			if result := state.step(ctx, command{Action: "prepare"}); !result.OK || result.SetupKey != fixtureSecret {
				t.Fatal("synthetic prepare failed")
			}
			client.key.Expires = tc.read
			now = fixtureNow.Add(2 * time.Second)
			result := state.step(ctx, command{Action: "reconcile", ExpectedPeerID: "fixture-peer"})
			if !tc.accept {
				if result.OK || result.Code != "key_reconciliation_failed" || result.PeerOwned || slicesCount(client.calls, "find-peer") != 0 {
					t.Fatal("unexpected expiry granted ownership")
				}
				if result = state.step(ctx, command{Action: "disable"}); result.OK || result.Code != "reconcile_required" || slicesCount(client.calls, "disable") != 0 {
					t.Fatal("failed reconciliation granted mutation")
				}
				return
			}
			if !result.OK || !result.PeerOwned || !state.key.Expires.Equal(tc.read) || slicesCount(client.calls, "create") != 1 {
				t.Fatal("first owned read did not pin the provider expiry")
			}
			if result = state.step(ctx, command{Action: "disable"}); !result.OK || !result.KeyDisabled {
				t.Fatal("exact bound key could not be disabled")
			}
			client.inspectDrift = true
			if result = state.step(ctx, command{Action: "delete-peer"}); result.OK || result.Code != "key_changed" || slicesCount(client.calls, "delete-peer") != 0 {
				t.Fatal("later expiry drift granted deletion")
			}
		})
	}
}
