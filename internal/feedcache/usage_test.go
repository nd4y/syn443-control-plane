package feedcache

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/subscriptions"
)

// Choose the second reader deliberately. Neither the order of readers nor the
// reader responsible for a cache miss grants permission to see byte counts.
func usageFixture() config {
	c := fixture()
	c.Sources[0].UsageReader = usageReader(c.Sources[0].Readers[1])
	return c
}

func openUsageFixture(t *testing.T, c config) *Service {
	t.Helper()
	sealed, err := Seal(key(9), raw(t, c))
	if err != nil || bytes.Contains(sealed, []byte(c.Sources[0].Readers[1])) {
		t.Fatal("usage configuration not sealed")
	}
	s, err := Open(key(9), sealed)
	if err != nil || len(s.readers) != 2 {
		t.Fatal("usage configuration not restored")
	}
	return s
}

func usageRequest(s *Service, reader byte, accept ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("GET", Path, nil)
	r.Header.Set("Authorization", "Bearer "+capability(reader))
	for _, v := range accept {
		r.Header.Add("SYN443-Accept-Usage", v)
	}
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w
}

func checkUsageReply(t *testing.T, w *httptest.ResponseRecorder, status int, access, age, usage string) {
	t.Helper()
	checkProjectionAge(t, w, status, access, age)
	values := w.Result().Header.Values("SYN443-Feed-Usage")
	for name, fields := range w.Result().Header {
		if !strings.EqualFold(name, "SYN443-Feed-Usage") {
			for _, value := range fields {
				if strings.Contains(value, "1844674407370955161") || strings.Contains(value, "used=") || strings.Contains(value, "total=") {
					t.Fatal("usage escaped into another header")
				}
			}
		}
	}
	if usage == "" {
		if len(values) != 0 {
			t.Fatal("unexpected usage disclosure")
		}
	} else if len(values) != 1 || values[0] != usage {
		t.Fatal("incorrect usage receipt")
	}
	if status == 200 {
		want := `{"version":1,"exits":[{"key":"` + fixture().Sources[0].Keys[0] + `","server":"edge.example"}]}`
		if w.Body.String() != want {
			t.Fatal("usage changed address-only projection")
		}
	}
}

func TestLimitedFeedUsageReaderSealAndScope(t *testing.T) {
	legacy := raw(t, fixture())
	if bytes.Contains(legacy, []byte(`"usageReader"`)) {
		t.Fatal("ordinary configuration must omit usage reader")
	}
	c := usageFixture()
	reader := c.Sources[0].Readers[1]
	if !bytes.Contains(raw(t, c), []byte(`"usageReader":"`+reader+`"`)) {
		t.Fatal("missing explicit usage reader")
	}
	openUsageFixture(t, c)
	// Inject at the JSON boundary so null and an empty string cannot be
	// mistaken for an omitted field by the in-memory encoder.
	other := digest(bytes.Repeat([]byte{3}, 32))
	mixed := strings.ToUpper(reader[:32]) + reader[32:]
	for _, field := range []string{
		`"usageReader":null`, `"usageReader":""`, `"usageReader":false`,
		`"usageReader":"` + other + `"`, `"usageReader":"` + mixed + `"`,
		`"usageReader":"` + reader[:63] + `"`, `"usageReader":"` + capability(2) + `"`,
		`"usageReader":["` + reader + `"]`, `"UsageReader":"` + reader + `"`,
		`"usageReader":"` + reader + `","usageReader":"` + c.Sources[0].Readers[0] + `"`,
	} {
		data := bytes.Replace(legacy, []byte(`"minutes":`), []byte(field+`,"minutes":`), 1)
		if sealed, err := Seal(key(9), data); err != ErrInvalid || len(sealed) != 0 {
			t.Fatal("invalid usage reader admitted")
		}
	}

	// Authorization is local to one source, even inside the same envelope.
	second := fixture().Sources[0]
	second.Readers = []string{other}
	second.Credential.URL = "https://upstream.example/second"
	second.Credential.ClientID = ""
	c.Sources = append(c.Sources, second)
	sealed, err := Seal(key(9), raw(t, c))
	if err != nil {
		t.Fatal("independent source rejected")
	}
	s, err := Open(key(9), sealed)
	if err != nil {
		t.Fatal("independent source not restored")
	}
	s.clock = func() feedTime { return readFeedTime(time.Unix(10000, 0)) }
	s.fetch = func(_ context.Context, cfg subscriptions.FetchConfig, _ subscriptions.Cache, started time.Time) (subscriptions.Fetched, error) {
		if cfg.URL != second.Credential.URL {
			t.Fatal("wrong source selected")
		}
		q := subscriptions.Quota{Known: true, Used: 1, Limit: 5, ObservedAt: started.Unix()}
		return subscriptions.Fetched{Raw: []byte(line), Quota: q}, nil
	}
	// Even a sole reader requires an explicit grant on that source.
	checkUsageReply(t, usageRequest(s, 3, "v1"), 200, "v1;quota=ok;expires=0", "0", "")
	c.Sources[0].UsageReader = usageReader(other)
	if _, err := Seal(key(9), raw(t, c)); err != ErrInvalid {
		t.Fatal("reader from another source authorized")
	}
}

func TestLimitedFeedUsageNegotiationAndPrivacy(t *testing.T) {
	const access = "v1;quota=ok;expires=90000"
	const receipt = "v1;used=18446744073709551614;total=18446744073709551615;ageMs=0"
	now := time.Unix(10000, 0)
	q, err := subscriptions.ParseQuota("upload=4; download=18446744073709551610; total=18446744073709551615; expire=90000", now)
	if err != nil {
		t.Fatal("invalid test quota")
	}
	for _, c := range []config{fixture(), usageFixture()} {
		s := openUsageFixture(t, c)
		s.clock = func() feedTime { return readFeedTime(now) }
		calls := 0
		s.fetch = func(context.Context, subscriptions.FetchConfig, subscriptions.Cache, time.Time) (subscriptions.Fetched, error) {
			calls++
			return subscriptions.Fetched{Raw: []byte(line), Quota: q}, nil
		}
		checkUsageReply(t, usageRequest(s, 3, "v1"), 404, "", "", "")
		if calls != 0 {
			t.Fatal("unknown reader triggered provider fetch")
		}
		checkUsageReply(t, usageRequest(s, 1, "v1"), 200, access, "0", "")
		want := ""
		if c.Sources[0].UsageReader != "" {
			want = receipt
		}
		checkUsageReply(t, usageRequest(s, 2, "v1"), 200, access, "0", want)
		for _, accept := range [][]string{nil, {""}, {"V1"}, {"v2"}, {"v1 "}, {"v1, v1"}, {"v1", "v1"}, {"v1", "v2"}, {"", "v1"}} {
			checkUsageReply(t, usageRequest(s, 2, accept...), 200, access, "0", "")
		}
		checkUsageReply(t, usageRequest(s, 1, "v1"), 200, access, "0", "")
		checkUsageReply(t, usageRequest(s, 2, "v1"), 200, access, "0", want)
		if calls != 1 {
			t.Fatal("negotiating usage changed provider cadence")
		}
		item := s.readers[sha256.Sum256(bytes.Repeat([]byte{2}, 32))]
		for _, obj := range []any{s, c.Sources[0], c.Sources[0].UsageReader, item, item.snapshot(readFeedTime(now))} {
			for _, format := range []string{"%v", "%+v", "%#v"} {
				out := fmt.Sprintf(format, obj)
				if strings.Contains(out, "1844674407370955161") || strings.Contains(out, c.Sources[0].Readers[1]) {
					t.Fatal("unredacted usage in diagnostic formatting")
				}
			}
		}
	}
}

func TestLimitedFeedUsageRevalidationAndAge(t *testing.T) {
	c := usageFixture()
	c.Sources[0].Minutes = 90
	s := openUsageFixture(t, c)
	first := time.Unix(10000, 0)
	now := first
	s.clock = func() feedTime { return readFeedTime(now) }
	calls := 0
	s.fetch = func(_ context.Context, _ subscriptions.FetchConfig, prev subscriptions.Cache, started time.Time) (subscriptions.Fetched, error) {
		calls++
		if (calls == 2 || calls == 3) && prev.ETag != "initial" {
			t.Fatal("revalidation lost validator")
		}
		q := subscriptions.Quota{Known: true, Used: 7, Limit: 30, ObservedAt: started.Unix()}
		switch calls {
		case 1:
			now = now.Add(time.Second + time.Nanosecond)
			return subscriptions.Fetched{Raw: []byte(line), Quota: q, Cache: subscriptions.Cache{ETag: "initial"}}, nil
		case 2:
			return subscriptions.Fetched{NotModified: true, Cache: prev}, nil
		case 3:
			q.Used, q.Limit = 0, 0
			return subscriptions.Fetched{NotModified: true, Cache: prev, Quota: q}, nil
		case 4:
			// A rejected exit can tighten the lease, never publish its usage.
			q.ExpiresAt = 90000
			return subscriptions.Fetched{Raw: []byte(strings.Replace(line, "443?", "444?", 1)), Quota: q}, nil
		case 5:
			return subscriptions.Fetched{}, subscriptions.ErrAccess
		default:
			return subscriptions.Fetched{}, subscriptions.ErrRevoked
		}
	}
	read := func() *httptest.ResponseRecorder { return usageRequest(s, 2, "v1") }
	const access = "v1;quota=ok;expires=0"
	const usage = "v1;used=7;total=30;ageMs="
	checkUsageReply(t, read(), 200, access, "1001", usage+"1001")
	// The lifetime starts before the provider call. The scheduled refresh
	// starts later. Never round a stale reading down into the valid range.
	now = first.Add(90*time.Minute - time.Millisecond)
	checkUsageReply(t, read(), 200, access, "5399999", usage+"5399999")
	now = now.Add(time.Nanosecond)
	checkUsageReply(t, read(), 200, access, "5400000", "")
	now = first.Add(90 * time.Minute)
	checkUsageReply(t, read(), 200, access, "5400000", "")
	if calls != 1 {
		t.Fatal("stale usage prompted an early refresh")
	}
	now = now.Add(time.Second + time.Nanosecond)
	checkUsageReply(t, read(), 200, "v1;quota=unknown;expires=0", "0", "")
	now = now.Add(90 * time.Minute)
	checkUsageReply(t, read(), 200, access, "0", "v1;used=0;total=0;ageMs=0")
	now = now.Add(90 * time.Minute)
	checkUsageReply(t, read(), 503, "v1;quota=unknown;expires=90000", "0", "")
	now = now.Add(5 * time.Minute)
	checkUsageReply(t, read(), 503, "v1;quota=unknown;expires=90000", "300000", "")
	now = now.Add(90 * time.Minute)
	checkUsageReply(t, read(), 410, "", "", "")
	now = now.Add(24 * time.Hour)
	checkUsageReply(t, read(), 410, "", "", "")
	if calls != 6 {
		t.Fatal("revalidation or revocation cadence changed")
	}
}

func TestLimitedFeedUsageRestrictionsAndRollback(t *testing.T) {
	s := openUsageFixture(t, usageFixture())
	first := time.Unix(10000, 0)
	now := first
	s.clock = func() feedTime { return readFeedTime(now) }
	calls := 0
	s.fetch = func(_ context.Context, _ subscriptions.FetchConfig, _ subscriptions.Cache, started time.Time) (subscriptions.Fetched, error) {
		calls++
		q := subscriptions.Quota{Known: true, Used: 13, Limit: 10, ExpiresAt: 10060, ObservedAt: started.Unix()}
		if calls == 1 {
			return subscriptions.Fetched{Quota: q}, subscriptions.ErrExhausted
		}
		q.Used, q.ExpiresAt = 3, 14000
		return subscriptions.Fetched{Quota: q, Raw: []byte(line)}, nil
	}
	read := func() *httptest.ResponseRecorder { return usageRequest(s, 2, "v1") }
	const spent = "v1;quota=spent;expires=10060"
	check := func(w *httptest.ResponseRecorder, age, usage string) {
		t.Helper()
		checkUsageReply(t, w, 204, spent, age, usage)
		bound := age
		if age == "" {
			bound = "unknown"
		}
		checkProjectionBounds(t, w, spent, age, bound, bound)
	}
	check(read(), "0", "v1;used=13;total=10;ageMs=0")
	now = now.Add(30 * time.Second)
	check(usageRequest(s, 1, "v1"), "30000", "")
	check(usageRequest(s, 2, "v1", "v1"), "30000", "")
	check(read(), "30000", "v1;used=13;total=10;ageMs=30000")
	now = now.Add(-time.Second)
	check(read(), "", "")
	now = first.Add(time.Minute)
	check(read(), "60000", "")
	now = first.Add(time.Hour)
	checkUsageReply(t, read(), 200, "v1;quota=ok;expires=14000", "0", "v1;used=3;total=10;ageMs=0")
	now = now.Add(-time.Second)
	checkUsageReply(t, read(), 503, "v1;quota=unknown;expires=14000", "", "")
	now = time.Unix(14000, 0)
	checkUsageReply(t, read(), 204, "v1;quota=ok;expires=14000", "400000", "")
	if calls != 2 {
		t.Fatal("unexpected provider checks while restricted")
	}

	// Start without an expiry to isolate a rollback within the provider call.
	// Even after the clock catches up, this measurement has no reliable age.
	s = openUsageFixture(t, usageFixture())
	s.clock = func() feedTime { return readFeedTime(now) }
	s.fetch = func(_ context.Context, _ subscriptions.FetchConfig, _ subscriptions.Cache, started time.Time) (subscriptions.Fetched, error) {
		now = now.Add(-time.Second)
		q := subscriptions.Quota{Known: true, Used: 10, Limit: 10, ObservedAt: started.Unix()}
		return subscriptions.Fetched{Quota: q}, subscriptions.ErrExhausted
	}
	checkUsageReply(t, read(), 204, "v1;quota=spent;expires=0", "", "")
	now = now.Add(2 * time.Second)
	checkUsageReply(t, read(), 204, "v1;quota=spent;expires=0", "", "")
}

func TestLimitedFeedUsageConcurrentReaders(t *testing.T) {
	s := openUsageFixture(t, usageFixture())
	const readers = 12
	var clocks, calls atomic.Int32
	entered := make(chan struct{})
	s.clock = func() feedTime {
		if clocks.Add(1) == readers {
			close(entered)
		}
		return readFeedTime(time.Unix(10000, 0))
	}
	s.fetch = func(ctx context.Context, _ subscriptions.FetchConfig, _ subscriptions.Cache, started time.Time) (subscriptions.Fetched, error) {
		calls.Add(1)
		select {
		case <-entered:
			q := subscriptions.Quota{Known: true, Used: 9, Limit: 30, ObservedAt: started.Unix()}
			return subscriptions.Fetched{Raw: []byte(line), Quota: q}, nil
		case <-ctx.Done():
			return subscriptions.Fetched{}, ctx.Err()
		}
	}
	type result struct {
		reply *httptest.ResponseRecorder
		want  string
	}
	done := make(chan result, readers)
	for i := range readers {
		go func() {
			switch i % 4 {
			case 0:
				done <- result{usageRequest(s, 2, "v1"), "v1;used=9;total=30;ageMs=0"}
			case 1:
				done <- result{usageRequest(s, 1, "v1"), ""}
			case 2:
				done <- result{usageRequest(s, 2), ""}
			case 3:
				done <- result{usageRequest(s, 2, "v1", "v1"), ""}
			}
		}()
	}
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	for range readers {
		select {
		case r := <-done:
			checkUsageReply(t, r.reply, 200, "v1;quota=ok;expires=0", "0", r.want)
		case <-timer.C:
			t.Fatal("concurrent usage reads did not finish")
		}
	}
	if calls.Load() != 1 {
		t.Fatal("usage readers did not share one upstream request")
	}
}
