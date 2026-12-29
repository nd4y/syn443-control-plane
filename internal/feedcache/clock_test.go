package feedcache

import (
	"context"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/subscriptions"
)

// Move the two readings independently without changing the host clock.
func syntheticFeedTime(instant, wall time.Duration) feedTime {
	base := time.Unix(10000, 0)
	return feedTime{instant: base.Add(instant), wall: base.Add(wall)}
}

func TestLimitedFeedWallRollbackBetweenReads(t *testing.T) {
	s := openUsageFixture(t, usageFixture())
	now := syntheticFeedTime(0, 0)
	s.clock = func() feedTime { return now }
	calls := 0
	s.fetch = func(_ context.Context, _ subscriptions.FetchConfig, _ subscriptions.Cache, started time.Time) (subscriptions.Fetched, error) {
		calls++
		q := subscriptions.Quota{Known: true, Used: 7, Limit: 30, ExpiresAt: 90000, ObservedAt: started.Unix()}
		return subscriptions.Fetched{Raw: []byte(line), Quota: q}, nil
	}
	const ok = "v1;quota=ok;expires=90000"
	const usage = "v1;used=7;total=30;ageMs="
	checkUsageReply(t, usageRequest(s, 2, "v1"), 200, ok, "0", usage+"0")
	now = syntheticFeedTime(2*time.Minute, 3*time.Minute)
	checkUsageReply(t, usageRequest(s, 2, "v1"), 200, ok, "180000", usage+"180000")

	// Wall time is still later than the fetch, but earlier than the last read.
	now = syntheticFeedTime(4*time.Minute, 2*time.Minute)
	checkUsageReply(t, usageRequest(s, 2, "v1"), 503, "v1;quota=unknown;expires=90000", "", "")
	now = syntheticFeedTime(4*time.Minute+time.Second, 3*time.Minute)
	checkUsageReply(t, usageRequest(s, 2, "v1"), 200, ok, "241000", usage+"241000")
	if calls != 1 {
		t.Fatal("wall rollback prompted an upstream refresh")
	}
}

func TestLimitedFeedWallRollbackDuringFetch(t *testing.T) {
	for _, exhausted := range []bool{false, true} {
		s := openUsageFixture(t, usageFixture())
		now := syntheticFeedTime(0, 0)
		s.clock = func() feedTime { return now }
		const duration = 7 * time.Second
		calls := 0
		s.fetch = func(_ context.Context, _ subscriptions.FetchConfig, _ subscriptions.Cache, started time.Time) (subscriptions.Fetched, error) {
			calls++
			q := subscriptions.Quota{Known: true, Used: 7, Limit: 30, ObservedAt: started.Unix()}
			if calls == 1 {
				now = syntheticFeedTime(duration, -time.Second)
				if exhausted {
					q.Used = q.Limit
					return subscriptions.Fetched{Quota: q}, subscriptions.ErrExhausted
				}
			}
			return subscriptions.Fetched{Raw: []byte(line), Quota: q}, nil
		}
		delay, status, access := 5*time.Minute, 503, ""
		if exhausted {
			delay, status, access = time.Hour, 204, "v1;quota=spent;expires=0"
		}
		checkUsageReply(t, usageRequest(s, 2, "v1"), status, access, "", "")
		// Catching up cannot validate the original measurement. The pause
		// starts at completion, even if the wall clock has jumped ahead.
		now = syntheticFeedTime(duration+delay-time.Millisecond, duration+delay+time.Minute)
		checkUsageReply(t, usageRequest(s, 2, "v1"), status, access, "", "")
		if calls != 1 {
			t.Fatal("provider pause shortened after an interrupted observation")
		}
		now = syntheticFeedTime(duration+delay, duration+delay+time.Minute+time.Millisecond)
		checkUsageReply(t, usageRequest(s, 2, "v1"), 200, "v1;quota=ok;expires=0", "0", "v1;used=7;total=30;ageMs=0")
		if calls != 2 {
			t.Fatal("provider refresh did not resume at the end of the pause")
		}
	}
}

func TestLimitedFeedAgeUsesLongerClockWithoutEarlyRefresh(t *testing.T) {
	for _, wallAhead := range []bool{true, false} {
		s := openUsageFixture(t, usageFixture())
		now := syntheticFeedTime(0, 0)
		s.clock = func() feedTime { return now }
		calls := 0
		s.fetch = func(_ context.Context, _ subscriptions.FetchConfig, _ subscriptions.Cache, started time.Time) (subscriptions.Fetched, error) {
			calls++
			if !started.Equal(now.wall) {
				t.Fatal("provider received an elapsed instant instead of wall time")
			}
			if calls == 1 {
				now = syntheticFeedTime(3*time.Second, 3*time.Second)
			}
			q := subscriptions.Quota{Known: true, Used: 7, Limit: 30, ObservedAt: started.Unix()}
			return subscriptions.Fetched{Raw: []byte(line), Quota: q}, nil
		}
		const ok = "v1;quota=ok;expires=0"
		const usage = "v1;used=7;total=30;ageMs="
		checkUsageReply(t, usageRequest(s, 2, "v1"), 200, ok, "3000", usage+"3000")
		// Usage ages from request start. Scheduling uses elapsed time since
		// completion and must neither advance nor stall with the wall clock.
		at := func(longer, shorter time.Duration) feedTime {
			if wallAhead {
				return syntheticFeedTime(shorter, longer)
			}
			return syntheticFeedTime(longer, shorter)
		}
		now = at(time.Hour-time.Millisecond, 2*time.Minute)
		checkUsageReply(t, usageRequest(s, 2, "v1"), 200, ok, "3599999", usage+"3599999")
		now = at(time.Hour, 2*time.Minute+time.Millisecond)
		checkUsageReply(t, usageRequest(s, 2, "v1"), 200, ok, "3600000", "")
		wall := 3 * time.Minute
		age := "3602999"
		if wallAhead {
			wall = 2 * time.Hour
			age = "7200000"
		}
		now = syntheticFeedTime(time.Hour+3*time.Second-time.Millisecond, wall)
		checkUsageReply(t, usageRequest(s, 2, "v1"), 200, ok, age, "")
		if calls != 1 {
			t.Fatal("expiry of displayed usage prompted an early refresh")
		}
		now = syntheticFeedTime(time.Hour+3*time.Second, wall+time.Millisecond)
		checkUsageReply(t, usageRequest(s, 2, "v1"), 200, ok, "0", usage+"0")
		if calls != 2 {
			t.Fatal("wall clock changed the provider interval")
		}
	}
}

func TestLimitedFeedInstantRollbackKeepsRestrictions(t *testing.T) {
	// Exact equality checks that the original monotonic reading survives.
	sample := time.Now()
	if got := readFeedTime(sample); got.instant != sample || got.wall != sample.Round(0) {
		t.Fatal("feed clock lost the original instant or retained a monotonic wall reading")
	}
	s := openUsageFixture(t, usageFixture())
	now := syntheticFeedTime(0, 0)
	s.clock = func() feedTime { return now }
	calls := 0
	s.fetch = func(_ context.Context, _ subscriptions.FetchConfig, _ subscriptions.Cache, started time.Time) (subscriptions.Fetched, error) {
		calls++
		q := subscriptions.Quota{Known: true, Used: 13, Limit: 10, ExpiresAt: 10060, ObservedAt: started.Unix()}
		return subscriptions.Fetched{Quota: q}, subscriptions.ErrExhausted
	}
	const spent = "v1;quota=spent;expires=10060"
	const usage = "v1;used=13;total=10;ageMs="
	check := func(age, bound, counters string) {
		t.Helper()
		w := usageRequest(s, 2, "v1")
		checkUsageReply(t, w, 204, spent, age, counters)
		checkProjectionBounds(t, w, spent, age, bound, bound)
	}
	check("0", "0", usage+"0")
	now = syntheticFeedTime(30*time.Second, 30*time.Second)
	check("30000", "30000", usage+"30000")
	now = syntheticFeedTime(29*time.Second, 31*time.Second)
	check("", "unknown", "")
	now = syntheticFeedTime(30*time.Second, 32*time.Second)
	check("32000", "32000", usage+"32000")
	now = syntheticFeedTime(31*time.Second, time.Minute)
	check("60000", "60000", "")
	if calls != 1 {
		t.Fatal("clock reversal or expiry retried a restricted source")
	}
}
