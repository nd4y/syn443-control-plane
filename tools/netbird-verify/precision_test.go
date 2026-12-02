package main

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
)

// This demonstrates the original verifier's stricter CREATE-to-LIST comparison
// under one documented public provider persistence mechanism. The original
// Cloud POST timestamp was not retained, so this is not incident causality.
func TestOwnerVerifierReproducesSubmicrosecondCreateReadMismatchWithoutMutation(t *testing.T) {
	client := fakeClient()
	client.key.Expires = fixtureNow.Add(24*time.Hour + 999999999*time.Nanosecond)
	state := session{client: client, owner: fixtureOwner(), now: func() time.Time { return fixtureNow }}
	if result := state.step(context.Background(), command{Action: "prepare"}); !result.OK || result.SetupKey != fixtureSecret {
		t.Fatal("synthetic prepare failed")
	}
	codec := &pgtype.TimestamptzCodec{}
	mapping := pgtype.NewMap()
	value := pgtype.Timestamptz{Time: client.key.Expires, Valid: true}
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
	if err != nil || !ok || persisted.Equal(state.key.Expires) || persisted.UnixMilli() != state.key.Expires.UnixMilli() {
		t.Fatal("synthetic persistence distinction missing")
	}
	client.key.Expires = persisted
	result := state.step(context.Background(), command{Action: "reconcile", ExpectedPeerID: "fixture-peer"})
	if result.OK || result.Code != "key_reconciliation_failed" || result.PeerOwned {
		t.Fatal("original closed failure was not reproduced")
	}
	if result = state.step(context.Background(), command{Action: "disable"}); result.OK || result.Code != "reconcile_required" {
		t.Fatal("failed reconciliation granted mutation")
	}
	if slicesCount(client.calls, "create") != 1 || slicesCount(client.calls, "find-peer") != 0 || slicesCount(client.calls, "disable") != 0 || slicesCount(client.calls, "delete-peer") != 0 || slicesCount(client.calls, "delete-key") != 0 {
		t.Fatal("failed comparison changed provider ownership or repeated a mutation")
	}
}
