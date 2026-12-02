package enrollment

import (
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/nd4y/syn443-control-plane/internal/netbirdapi"
)

// NetBird v0.84.1's public CREATE path returns its generated in-memory
// timestamp; its pgx persistence codecs truncate to microseconds. This fixture
// exercises our actual codec and broker predicate, not a Cloud incident replay.
func TestBrokerProviderExpiryPersistencePreservesTheExactMillisecondFence(t *testing.T) {
	for _, format := range []int16{pgtype.BinaryFormatCode, pgtype.TextFormatCode} {
		for _, nanos := range []int{1, 999, 1000, 999499, 999999, 1000000, 999999499, 999999999} {
			created := time.Date(2026, 1, 2, 3, 4, 5, nanos, time.UTC)
			codec := &pgtype.TimestamptzCodec{}
			mapping := pgtype.NewMap()
			value := pgtype.Timestamptz{Time: created, Valid: true}
			plan := codec.PlanEncode(mapping, pgtype.TimestamptzOID, format, value)
			if plan == nil {
				t.Fatal("timestamp codec unavailable")
			}
			encoded, err := plan.Encode(value, nil)
			if err != nil {
				t.Fatal("timestamp encode failed")
			}
			decoded, err := codec.DecodeValue(mapping, pgtype.TimestamptzOID, format, encoded)
			persisted, ok := decoded.(time.Time)
			if err != nil || !ok || !persisted.Equal(created.Truncate(time.Microsecond)) || persisted.UnixMilli() != created.UnixMilli() {
				t.Fatal("timestamp persistence crossed the original millisecond fence")
			}
			job := &brokerJob{operation: "fixture-operation", providerID: "fixture-key", providerExpires: created.UnixMilli(), used: 1, scope: BrokerScope{Groups: []string{"fixture-group"}}}
			key := netbirdapi.SetupKey{ID: "fixture-key", Name: "syn443-fixture-operation", Type: "one-off", UsageLimit: 1, UsedTimes: 1, Expires: persisted, Groups: []string{"fixture-group"}}
			if !validBrokerKey(job, key) {
				t.Fatal("microsecond persistence rejected the unchanged owned key")
			}
			for _, mutate := range []func(*netbirdapi.SetupKey){
				func(k *netbirdapi.SetupKey) { k.Expires = k.Expires.Add(time.Millisecond) },
				func(k *netbirdapi.SetupKey) { k.Expires = k.Expires.Add(-time.Millisecond) },
				func(k *netbirdapi.SetupKey) { k.ID = "foreign-key" },
				func(k *netbirdapi.SetupKey) { k.Name = "foreign-operation" },
				func(k *netbirdapi.SetupKey) { k.Type = "reusable" },
				func(k *netbirdapi.SetupKey) { k.UsageLimit = 2 },
				func(k *netbirdapi.SetupKey) { k.UsedTimes = 0 },
				func(k *netbirdapi.SetupKey) { k.UsedTimes = 2 },
				func(k *netbirdapi.SetupKey) { k.Groups = []string{"foreign-group"} },
			} {
				changed := key
				mutate(&changed)
				if validBrokerKey(job, changed) {
					t.Fatal("changed expiry or owned key scope accepted")
				}
			}
		}
	}
}
