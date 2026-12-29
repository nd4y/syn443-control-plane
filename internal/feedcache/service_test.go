package feedcache

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/subscriptions"
)

const line = "vless://01234567-89ab-4def-8123-456789abcdef@edge.example:443?security=tls&path=%2Fa#Lab%20X"

func digest(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
func capability(n byte) string {
	return base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{n}, 32))
}
func key(n byte) string { return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{n}, 32)) }
func fixture() config {
	return config{Version: 1, Sources: []source{{
		Credential: protectedCredential{URL: "https://upstream.example/fixture", ClientID: "12345678-9abc-4def-8abc-123456789abc"},
		Keys:       []string{digest([]byte(strings.Replace(line, "edge.example", "_", 1)))},
		Readers:    []string{digest(bytes.Repeat([]byte{1}, 32)), digest(bytes.Repeat([]byte{2}, 32))}, Minutes: 60,
	}}}
}
func raw(t *testing.T, c config) []byte {
	t.Helper()
	data, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
func service(t *testing.T) *Service {
	t.Helper()
	s, err := parse(raw(t, fixture()))
	if err != nil {
		t.Fatal(err)
	}
	return s
}
func request(s *Service, n byte) *httptest.ResponseRecorder {
	r := httptest.NewRequest("GET", Path, nil)
	r.Header.Set("Authorization", "Bearer "+capability(n))
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w
}

func TestLimitedFeedSealAndScope(t *testing.T) {
	c := fixture()
	data := raw(t, c)
	for _, txt := range []string{"null", "\"\""} {
		malformed := bytes.Replace(data, []byte(`"12345678-9abc-4def-8abc-123456789abc"`), []byte(txt), 1)
		if _, err := parse(malformed); err == nil {
			t.Fatal("explicit empty client")
		}
	}
	legacy := fixture()
	legacy.Sources[0].Credential.ClientID = ""
	if _, err := parse(raw(t, legacy)); err != nil {
		t.Fatal("opt-in required")
	}
	seal, err := Seal(key(1), data)
	if err != nil || bytes.Contains(seal, []byte("upstream")) {
		t.Fatal("seal")
	}
	again, err := Seal(key(1), data)
	if err != nil || bytes.Equal(seal, again) {
		t.Fatal("nonce reuse")
	}
	if _, err = Open(key(2), seal); err == nil {
		t.Fatal("wrong key")
	}
	s, err := Open(key(1), seal)
	if err != nil || len(s.readers) != 2 {
		t.Fatal("round trip")
	}
	for _, v := range []any{s, c.Sources[0], s.readers[sha256.Sum256(bytes.Repeat([]byte{1}, 32))]} {
		for _, format := range []string{"%v", "%#v"} {
			if strings.Contains(fmt.Sprintf(format, v), "fixture") {
				t.Fatal("log leak")
			}
		}
	}
	seal[2] ^= 1
	if _, err = Open(key(1), seal); err == nil {
		t.Fatal("modified envelope")
	}
	for _, edit := range []func(*source){
		func(c *source) { c.Credential.URL = "http://upstream.example/feed" },
		func(c *source) { c.Credential.AllowedNetworks = []string{"10.0.0.0/8"} },
		func(c *source) { c.Credential.Headers = map[string]string{"Accept": "text/plain"} },
		func(c *source) { c.Credential.RedirectOrigins = []string{"https://other.example"} },
		func(c *source) { c.Keys = append(c.Keys, c.Keys[0]) },
		func(c *source) { c.Keys = nil },
		func(c *source) { c.Readers = append(c.Readers, c.Readers[0]) },
		func(c *source) { c.Readers = []string{capability(3)} },
		func(c *source) { c.Minutes = 59 },
	} {
		c := fixture()
		edit(&c.Sources[0])
		if _, err := Seal(key(1), raw(t, c)); err == nil {
			t.Fatal("bad scope admitted")
		}
	}
}

func TestLimitedFeedRequiresBoundCapability(t *testing.T) {
	s := service(t)
	s.fetch = func(context.Context, subscriptions.FetchConfig, subscriptions.Cache, time.Time) (subscriptions.Fetched, error) {
		t.Fatal("unauthorized fetch")
		return subscriptions.Fetched{}, nil
	}
	for _, mutate := range []func(*http.Request){
		func(r *http.Request) { r.Header.Del("Authorization") },
		func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+capability(3)) },
		func(r *http.Request) { r.Header.Add("Authorization", "Bearer "+capability(1)) },
		func(r *http.Request) { r.Header.Set("Cookie", "test=1") },
		func(r *http.Request) { r.Header.Set("Origin", "https://other.example") },
		func(r *http.Request) { r.URL.RawQuery = "source=other" },
		func(r *http.Request) { r.URL.ForceQuery = true },
		func(r *http.Request) { r.URL.Path += "/" },
		func(r *http.Request) { r.Method = "POST" },
		func(r *http.Request) { r.ContentLength = -1 },
	} {
		req := httptest.NewRequest("GET", Path, nil)
		req.Header.Set("Authorization", "Bearer "+capability(1))
		mutate(req)
		w := httptest.NewRecorder()
		s.ServeHTTP(w, req)
		checkProjection(t, w, http.StatusNotFound, "")
	}
}

func TestLimitedFeedCoalescesReadersAndRevalidates(t *testing.T) {
	s := service(t)
	now := time.Unix(10000, 0)
	s.clock = func() feedTime { return readFeedTime(now) }
	var calls atomic.Int32
	s.fetch = func(_ context.Context, c subscriptions.FetchConfig, previous subscriptions.Cache, _ time.Time) (subscriptions.Fetched, error) {
		if c.URL != "https://upstream.example/fixture" || c.ClientID != fixture().Sources[0].Credential.ClientID {
			t.Error("wrong credential")
		}
		switch calls.Add(1) {
		case 1:
			return subscriptions.Fetched{Raw: []byte(line), Cache: subscriptions.Cache{ETag: "one"}}, nil
		case 2:
			if previous.ETag != "one" {
				t.Error("cache missing")
			}
			return subscriptions.Fetched{NotModified: true, Cache: previous}, nil
		case 3:
			return subscriptions.Fetched{Raw: []byte(strings.Replace(line, "443?", "444?", 1))}, nil
		case 4:
			return subscriptions.Fetched{Raw: []byte(strings.Replace(line, "edge.example", "other.example", 1))}, nil
		case 5:
			return subscriptions.Fetched{}, subscriptions.ErrAccess
		default:
			if previous != (subscriptions.Cache{}) {
				t.Error("denied source reused cache validators")
			}
			return subscriptions.Fetched{Raw: []byte(line)}, nil
		}
	}
	var wg sync.WaitGroup
	for i := range 32 {
		wg.Go(func() {
			w := request(s, byte(1+i%2))
			if w.Code != 200 || !strings.Contains(w.Body.String(), "edge.example") || strings.Contains(w.Body.String(), "vless") || strings.Contains(w.Body.String(), "upstream") {
				t.Errorf("response %d", w.Code)
			}
		})
	}
	wg.Wait()
	if calls.Load() != 1 {
		t.Fatal("duplicate reads")
	}
	now = now.Add(time.Hour)
	if request(s, 2).Code != 200 || calls.Load() != 2 {
		t.Fatal("revalidation")
	}
	now = now.Add(time.Hour)
	if request(s, 1).Code != 503 || request(s, 2).Code != 503 || calls.Load() != 3 {
		t.Fatal("scope or backoff")
	}
	now = now.Add(5 * time.Minute)
	w := request(s, 1)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "other.example") {
		t.Fatal("legitimate rotation rejected")
	}
	now = now.Add(time.Hour)
	if request(s, 2).Code != 503 {
		t.Fatal("denial")
	}
	now = now.Add(59 * time.Minute)
	checkProjection(t, request(s, 1), 503, "")
	if calls.Load() != 5 {
		t.Fatal("credential retry before interval")
	}
	now = now.Add(time.Minute)
	checkProjection(t, request(s, 2), 200, "v1;quota=unknown;expires=0")
	if calls.Load() != 6 {
		t.Fatal("transient denial never recovered")
	}
}
func TestLimitedFeedStopsAtQuotaAndRejectsCold304(t *testing.T) {
	for _, cold := range []bool{false, true} {
		now := time.Unix(50000, 0)
		s := service(t)
		s.clock = func() feedTime { return readFeedTime(now) }
		count := 0
		s.fetch = func(context.Context, subscriptions.FetchConfig, subscriptions.Cache, time.Time) (subscriptions.Fetched, error) {
			count++
			return subscriptions.Fetched{Raw: []byte(line), NotModified: cold, Quota: subscriptions.Quota{ExpiresAt: now.Add(time.Minute).Unix()}}, nil
		}
		if ok := request(s, 1).Code == 200; ok == cold {
			t.Fatal("first reply")
		}
		now = now.Add(time.Minute)
		if cold {
			checkProjection(t, request(s, 2), 503, "")
		} else {
			checkProjection(t, request(s, 2), 204, "v1;quota=unknown;expires=50060")
		}
		if count != 1 {
			t.Fatal("premature revalidation")
		}
	}
}

func TestLimitedFeedPreservesExpiryAndCancellation(t *testing.T) {
	s := service(t)
	item := s.readers[sha256.Sum256(bytes.Repeat([]byte{1}, 32))]
	now := time.Unix(4000, 0)
	s.clock = func() feedTime { return readFeedTime(now) }
	calls := 0
	s.fetch = func(_ context.Context, c subscriptions.FetchConfig, _ subscriptions.Cache, _ time.Time) (subscriptions.Fetched, error) {
		calls++
		if !c.AddressOnly {
			t.Fatal("unrestricted fetch")
		}
		result := subscriptions.Fetched{Raw: []byte(line)}
		if calls == 1 {
			result.Quota.ExpiresAt = now.Add(90 * time.Minute).Unix()
		}
		return result, nil
	}
	if request(s, 1).Code != 200 {
		t.Fatal("initial")
	}
	now = now.Add(time.Hour)
	if request(s, 2).Code != 200 {
		t.Fatal("revalidation")
	}
	now = now.Add(30 * time.Minute)
	checkProjection(t, request(s, 1), 204, "v1;quota=unknown;expires=9400")
	if calls != 2 {
		t.Fatal("expiry cleared")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if p := s.load(ctx, item); p.data != nil || p.status != 503 || p.access != "" {
		t.Fatal("canceled")
	}
}

func TestLimitedFeedRevocationNeverRevalidatesOrDisclosesMetadata(t *testing.T) {
	s := service(t)
	now := time.Unix(50000, 0)
	s.clock = func() feedTime { return readFeedTime(now) }
	calls := 0
	s.fetch = func(_ context.Context, _ subscriptions.FetchConfig, _ subscriptions.Cache, _ time.Time) (subscriptions.Fetched, error) {
		calls++
		if calls == 1 {
			return subscriptions.Fetched{Raw: []byte(line), Quota: subscriptions.Quota{Known: true, Limit: 100, Used: 7, ExpiresAt: 90000}}, nil
		}
		return subscriptions.Fetched{}, subscriptions.ErrRevoked
	}
	checkProjection(t, request(s, 1), 200, "v1;quota=ok;expires=90000")
	now = now.Add(time.Hour)
	checkProjection(t, request(s, 2), 410, "")
	now = now.Add(24 * time.Hour)
	checkProjection(t, request(s, 1), 410, "")
	checkProjection(t, request(s, 3), 404, "")
	if calls != 2 {
		t.Fatal("retried a revoked credential")
	}
}

func checkProjection(t *testing.T, w *httptest.ResponseRecorder, status int, access string) {
	t.Helper()
	checkProjectionHeaders(t, w, status, access, access != "")
}

func checkProjectionAge(t *testing.T, w *httptest.ResponseRecorder, status int, access, age string) {
	t.Helper()
	checkProjectionHeaders(t, w, status, access, age != "")
	if w.Result().Header.Get("SYN443-Feed-Age-Ms") != age {
		t.Fatal("incorrect source age")
	}
}

func checkProjectionBounds(t *testing.T, w *httptest.ResponseRecorder, access, age, quota, expires string) {
	t.Helper()
	checkProjectionAge(t, w, http.StatusNoContent, access, age)
	if w.Result().Header.Get("SYN443-Feed-Bounds-Ms") != "v1;quota="+quota+";expires="+expires {
		t.Fatal("incorrect independent restriction ages")
	}
}

func checkProjectionHeaders(t *testing.T, w *httptest.ResponseRecorder, status int, access string, withAge bool) {
	t.Helper()
	h := w.Result().Header
	ages := h.Values("SYN443-Feed-Age-Ms")
	if len(ages) > 1 || withAge != (len(ages) == 1) || withAge && ages[0] == "" {
		t.Fatal("age leaked or missing")
	}
	bounds := h.Values("SYN443-Feed-Bounds-Ms")
	combined := status == http.StatusNoContent && strings.HasPrefix(access, "v1;quota=spent;expires=") && access != "v1;quota=spent;expires=0"
	if len(bounds) > 1 || combined != (len(bounds) == 1) || combined && bounds[0] == "" {
		t.Fatal("restriction ages leaked or missing")
	}
	claims := h.Values("SYN443-Feed-Access")
	if w.Code != status || (status == 200) != (w.Body.Len() > 0) || h.Get("SYN443-Feed-Access") != access ||
		len(claims) > 1 || (access == "") != (len(claims) == 0) || len(h.Values("Subscription-Userinfo")) != 0 ||
		len(h.Values("ETag")) != 0 || len(h.Values("Last-Modified")) != 0 ||
		h.Get("Cache-Control") != "private, no-store" {
		t.Fatalf("unexpected access response %d, want %d", w.Code, status)
	}
}

func TestLimitedFeedPreservesBothRestrictionsUntilFullRenewal(t *testing.T) {
	s := service(t)
	first := time.Unix(10000, 0)
	now := first
	s.clock = func() feedTime { return readFeedTime(now) }
	calls := 0
	s.fetch = func(_ context.Context, _ subscriptions.FetchConfig, prev subscriptions.Cache, _ time.Time) (subscriptions.Fetched, error) {
		calls++
		if prev != (subscriptions.Cache{}) {
			t.Fatal("reused invalid validators")
		}
		ok := subscriptions.Quota{Known: true, Limit: 990001, Used: 67890, ExpiresAt: 99000}
		spent := subscriptions.Quota{Known: true, Limit: 9, Used: 10, ExpiresAt: 10100}
		switch calls {
		case 1:
			return subscriptions.Fetched{Quota: spent}, subscriptions.ErrExhausted
		case 2: // No header and a valid body prove neither condition.
			return subscriptions.Fetched{Raw: []byte(line)}, nil
		case 3: // Good quota, but no explicit later expiry.
			ok.ExpiresAt = 0
			return subscriptions.Fetched{Raw: []byte(line), Quota: ok}, nil
		case 4: // A changed exit must not validate the renewal.
			return subscriptions.Fetched{Raw: []byte(strings.Replace(line, "443?", "444?", 1)), Quota: ok}, nil
		case 5: // Revalidation without a fresh representation is not enough.
			return subscriptions.Fetched{NotModified: true, Quota: ok}, nil
		case 6:
			return subscriptions.Fetched{Raw: []byte(line), Quota: ok, Cache: subscriptions.Cache{ETag: "never-forward"}}, nil
		default:
			t.Fatal("duplicate refresh")
			return subscriptions.Fetched{}, subscriptions.ErrFetch
		}
	}
	for i := range 5 {
		checkProjectionAge(t, request(s, 1), 204, "v1;quota=spent;expires=10100", fmt.Sprint(now.Sub(first).Milliseconds()))
		now = now.Add(59 * time.Minute)
		checkProjectionAge(t, request(s, 2), 204, "v1;quota=spent;expires=10100", fmt.Sprint(now.Sub(first).Milliseconds()))
		if calls != i+1 {
			t.Fatal("quota retry ignored refresh interval")
		}
		now = now.Add(time.Minute)
	}
	checkProjection(t, request(s, 1), 200, "v1;quota=ok;expires=99000")
	checkProjection(t, request(s, 2), 200, "v1;quota=ok;expires=99000")
	if calls != 6 {
		t.Fatal("no recovery")
	}
}

func TestLimitedFeedDeadlineCrossingAndRenewal(t *testing.T) {
	s := service(t)
	now := time.Unix(4000, 0)
	s.clock = func() feedTime { return readFeedTime(now) }
	calls := 0
	s.fetch = func(_ context.Context, _ subscriptions.FetchConfig, prev subscriptions.Cache, _ time.Time) (subscriptions.Fetched, error) {
		calls++
		if calls == 1 {
			return subscriptions.Fetched{Raw: []byte(line), Quota: subscriptions.Quota{Known: true, ExpiresAt: 7601}, Cache: subscriptions.Cache{ETag: "initial"}}, nil
		}
		if calls == 2 {
			if prev.ETag != "initial" {
				t.Fatal("missing validator")
			}
			now = now.Add(time.Second)
			return subscriptions.Fetched{NotModified: true, Quota: subscriptions.Quota{Known: true, ExpiresAt: 30000}}, nil
		}
		if prev != (subscriptions.Cache{}) {
			t.Fatal("retained stale validators")
		}
		return subscriptions.Fetched{Raw: []byte(line), Quota: subscriptions.Quota{Known: true, ExpiresAt: 30000}}, nil
	}
	checkProjection(t, request(s, 1), 200, "v1;quota=ok;expires=7601")
	now = now.Add(-time.Second)
	checkProjectionAge(t, request(s, 2), 503, "v1;quota=unknown;expires=7601", "")
	now = now.Add(time.Hour + time.Second)
	checkProjectionAge(t, request(s, 1), 204, "v1;quota=ok;expires=7601", "3601000")
	now = now.Add(-time.Second)
	checkProjectionAge(t, request(s, 1), 204, "v1;quota=ok;expires=7601", "")
	now = now.Add(time.Hour + time.Second)
	checkProjection(t, request(s, 2), 200, "v1;quota=ok;expires=30000")
	if calls != 3 {
		t.Fatal("revalidation count")
	}
}

func TestLimitedFeedRejectedProjectionCanOnlyShortenKnownLease(t *testing.T) {
	s := service(t)
	now := time.Unix(1000, 0)
	s.clock = func() feedTime { return readFeedTime(now) }
	calls := 0
	s.fetch = func(_ context.Context, _ subscriptions.FetchConfig, _ subscriptions.Cache, _ time.Time) (subscriptions.Fetched, error) {
		calls++
		q := subscriptions.Quota{Known: true, Limit: 100, Used: 7, ExpiresAt: 90000}
		if calls == 1 {
			return subscriptions.Fetched{Raw: []byte(line), Quota: q}, nil
		}
		if calls == 2 {
			q.ExpiresAt = 5000
		}
		return subscriptions.Fetched{Raw: []byte(strings.Replace(line, "443?", "444?", 1)), Quota: q}, nil
	}
	checkProjection(t, request(s, 1), 200, "v1;quota=ok;expires=90000")
	now = now.Add(time.Hour)
	checkProjectionAge(t, request(s, 1), 503, "v1;quota=unknown;expires=5000", "0")
	now = now.Add(5 * time.Minute)
	checkProjectionAge(t, request(s, 2), 503, "v1;quota=unknown;expires=5000", "300000")
	now = now.Add(100 * time.Second)
	checkProjectionAge(t, request(s, 2), 204, "v1;quota=ok;expires=5000", "400000")
	if calls != 3 {
		t.Fatal("failed projection was accepted or not retried")
	}
}

func TestLimitedFeedMeasuresAgeFromUpstreamRequestAndRenewsOn304(t *testing.T) {
	s := service(t)
	now := time.Unix(50000, 0)
	s.clock = func() feedTime { return readFeedTime(now) }
	calls := 0
	s.fetch = func(_ context.Context, _ subscriptions.FetchConfig, prev subscriptions.Cache, _ time.Time) (subscriptions.Fetched, error) {
		calls++
		if calls == 1 {
			now = now.Add(8*time.Second + time.Nanosecond)
			return subscriptions.Fetched{Raw: []byte(line), Cache: subscriptions.Cache{ETag: "initial"}}, nil
		}
		if prev.ETag != "initial" {
			t.Fatal("missing validator")
		}
		return subscriptions.Fetched{NotModified: true, Cache: prev}, nil
	}
	check := func(n byte, want string) {
		checkProjectionAge(t, request(s, n), 200, "v1;quota=unknown;expires=0", want)
	}
	check(1, "8001")
	now = now.Add(11 * time.Minute)
	check(2, "668001")
	now = now.Add(49 * time.Minute)
	check(1, "0")
	if calls != 2 {
		t.Fatal("coalescing failed")
	}
}

func TestLimitedFeedNeverReissuesInheritedExpiryAsRenewal(t *testing.T) {
	for _, cached := range []bool{false, true} {
		s := service(t)
		state := "unknown"
		if cached {
			state = "ok"
		}
		now := time.Unix(1000, 0)
		s.clock = func() feedTime { return readFeedTime(now) }
		count := 0
		s.fetch = func(_ context.Context, _ subscriptions.FetchConfig, prev subscriptions.Cache, _ time.Time) (subscriptions.Fetched, error) {
			count++
			if count == 1 {
				return subscriptions.Fetched{Raw: []byte(line), Cache: subscriptions.Cache{ETag: "initial"}, Quota: subscriptions.Quota{Known: true, ExpiresAt: 5000}}, nil
			}
			if cached {
				return subscriptions.Fetched{NotModified: true, Cache: prev, Quota: subscriptions.Quota{Known: true}}, nil
			}
			return subscriptions.Fetched{Raw: []byte(line)}, nil
		}
		checkProjection(t, request(s, 1), 200, "v1;quota=ok;expires=5000")
		now = now.Add(time.Hour)
		checkProjectionAge(t, request(s, 1), 200, "v1;quota="+state+";expires=0;ceiling=5000", "0")
		now = now.Add(time.Second)
		checkProjectionAge(t, request(s, 2), 200, "v1;quota="+state+";expires=0;ceiling=5000", "1000")
		now = now.Add(399 * time.Second)
		checkProjectionAge(t, request(s, 2), 204, "v1;quota="+state+";expires=5000", "4000000")
		if count != 2 {
			t.Fatal("ignored interval")
		}
	}
}

func TestLimitedFeedUsesOldestEvidenceForCombinedRestrictions(t *testing.T) {
	s := service(t)
	now := time.Unix(1000, 0)
	s.clock = func() feedTime { return readFeedTime(now) }
	calls := 0
	s.fetch = func(context.Context, subscriptions.FetchConfig, subscriptions.Cache, time.Time) (subscriptions.Fetched, error) {
		calls++
		q := subscriptions.Quota{Known: true, Limit: 10, Used: 10}
		switch calls {
		case 1:
			now = now.Add(time.Nanosecond)
		case 2:
			// A rejected body can introduce a deadline, but cannot clear exhaustion.
			q.Used, q.ExpiresAt = 1, 90000
			return subscriptions.Fetched{Quota: q}, subscriptions.ErrEmpty
		case 3:
			// Newly confirmed exhaustion still inherits the earlier deadline.
		case 4:
			q.ExpiresAt = 90000
		default:
			t.Fatal("duplicate refresh")
		}
		return subscriptions.Fetched{Quota: q}, subscriptions.ErrExhausted
	}
	checkProjectionAge(t, request(s, 1), 204, "v1;quota=spent;expires=0", "1")
	now = now.Add(time.Hour)
	checkProjectionBounds(t, request(s, 2), "v1;quota=spent;expires=90000", "3600001", "3600001", "0")
	now = now.Add(time.Hour)
	checkProjectionBounds(t, request(s, 1), "v1;quota=spent;expires=90000", "3600000", "0", "3600000")
	now = now.Add(time.Hour)
	checkProjectionBounds(t, request(s, 2), "v1;quota=spent;expires=90000", "0", "0", "0")
}

func TestLimitedFeedBoundsAgeIndependentlyAtSevenDays(t *testing.T) {
	const access = "v1;quota=spent;expires=1000000"
	for _, quotaFirst := range []bool{false, true} {
		s := service(t)
		start := time.Unix(1000, 0)
		now := start
		s.clock = func() feedTime { return readFeedTime(now) }
		calls := 0
		s.fetch = func(context.Context, subscriptions.FetchConfig, subscriptions.Cache, time.Time) (subscriptions.Fetched, error) {
			calls++
			if calls > 2 {
				return subscriptions.Fetched{}, subscriptions.ErrFetch
			}
			// Count the provider's own elapsed time, rounded up to milliseconds.
			if calls == 2 {
				now = now.Add(time.Nanosecond)
			}
			first := calls == 1
			if first == quotaFirst {
				q := subscriptions.Quota{Known: true, Limit: 90123, Used: 90124}
				return subscriptions.Fetched{Quota: q}, subscriptions.ErrExhausted
			}
			q := subscriptions.Quota{Known: true, Limit: 90123, Used: 7, ExpiresAt: 1000000}
			if quotaFirst {
				// The deadline is new, but a rejected body cannot clear exhaustion.
				return subscriptions.Fetched{Quota: q}, subscriptions.ErrEmpty
			}
			return subscriptions.Fetched{Raw: []byte(line), Quota: q, Cache: subscriptions.Cache{ETag: "private"}}, nil
		}
		if quotaFirst {
			checkProjectionAge(t, request(s, 1), 204, "v1;quota=spent;expires=0", "0")
		} else {
			checkProjectionAge(t, request(s, 1), 200, "v1;quota=ok;expires=1000000", "0")
		}
		check := func(legacy, older, newer string) {
			t.Helper()
			quota, expiry := newer, older
			if quotaFirst {
				quota, expiry = older, newer
			}
			checkProjectionBounds(t, request(s, 2), access, legacy, quota, expiry)
		}
		now = start.Add(time.Hour)
		check("3600001", "3600001", "1")
		checkProjection(t, request(s, 3), 404, "")
		now = start.Add(7 * 24 * time.Hour)
		check("604800000", "604800000", "601200000")
		now = now.Add(time.Nanosecond)
		check("", "unknown", "601200001")
		now = start.Add(7 * 24 * time.Hour).Add(time.Hour)
		check("", "unknown", "604800000")
		now = now.Add(time.Nanosecond)
		check("", "unknown", "unknown")
		if calls != 4 {
			t.Fatal("unexpected provider refresh at age boundary")
		}
	}
}

func TestLimitedFeedBoundsStayUnknownAcrossClockRollback(t *testing.T) {
	const access = "v1;quota=spent;expires=90000"
	s := service(t)
	start := time.Unix(1000, 0)
	now := start
	s.clock = func() feedTime { return readFeedTime(now) }
	s.fetch = func(context.Context, subscriptions.FetchConfig, subscriptions.Cache, time.Time) (subscriptions.Fetched, error) {
		if now.After(start) {
			now = now.Add(-time.Second)
		}
		q := subscriptions.Quota{Known: true, Limit: 10, Used: 10, ExpiresAt: 90000}
		return subscriptions.Fetched{Quota: q}, subscriptions.ErrExhausted
	}
	checkProjectionBounds(t, request(s, 1), access, "0", "0", "0")
	// A clock reversal on a cached read invalidates both ages for that response.
	now = start.Add(-time.Second)
	checkProjectionBounds(t, request(s, 2), access, "", "unknown", "unknown")
	// A clock reversal during a new observation also invalidates later cache hits.
	now = start.Add(time.Hour)
	checkProjectionBounds(t, request(s, 1), access, "", "unknown", "unknown")
	now = now.Add(2 * time.Second)
	checkProjectionBounds(t, request(s, 2), access, "", "unknown", "unknown")
}

func TestLimitedFeedKeepsRestrictionsBeyondAgeWindow(t *testing.T) {
	for _, status := range []int{204, 503} {
		s := service(t)
		start := time.Unix(1000, 0)
		now := start
		s.clock = func() feedTime { return readFeedTime(now) }
		access := "v1;quota=spent;expires=0"
		q := subscriptions.Quota{Known: true, Limit: 10, Used: 10}
		err := subscriptions.ErrExhausted
		if status == 503 {
			access = "v1;quota=unknown;expires=1000000"
			q.Used, q.ExpiresAt, err = 1, 1000000, subscriptions.ErrEmpty
		}
		calls := 0
		s.fetch = func(context.Context, subscriptions.FetchConfig, subscriptions.Cache, time.Time) (subscriptions.Fetched, error) {
			calls++
			if calls == 1 || status == 503 {
				// Repeating an invalid response with the same deadline is no renewal.
				return subscriptions.Fetched{Quota: q}, err
			}
			return subscriptions.Fetched{}, subscriptions.ErrFetch
		}
		checkProjectionAge(t, request(s, 1), status, access, "0")
		now = start.Add(7 * 24 * time.Hour)
		checkProjectionAge(t, request(s, 2), status, access, "604800000")
		now = now.Add(time.Nanosecond)
		checkProjectionAge(t, request(s, 1), status, access, "")
		checkProjection(t, request(s, 3), 404, "")
		if calls != 2 {
			t.Fatal("aging the restriction caused a provider retry")
		}
	}
}

func TestLimitedFeedClockRollbackKeepsDenialWithoutFabricatingAge(t *testing.T) {
	s := service(t)
	now := time.Unix(1000, 0)
	s.clock = func() feedTime { return readFeedTime(now) }
	s.fetch = func(context.Context, subscriptions.FetchConfig, subscriptions.Cache, time.Time) (subscriptions.Fetched, error) {
		now = now.Add(-time.Second)
		q := subscriptions.Quota{Known: true, Limit: 10, Used: 10}
		return subscriptions.Fetched{Quota: q}, subscriptions.ErrExhausted
	}
	checkProjectionAge(t, request(s, 1), 204, "v1;quota=spent;expires=0", "")
	now = now.Add(2 * time.Second)
	checkProjectionAge(t, request(s, 2), 204, "v1;quota=spent;expires=0", "")
}

func TestLimitedFeedConcurrentReadersShareRestrictionAndAge(t *testing.T) {
	const readers = 8
	s := service(t)
	var clocks, calls atomic.Int32
	entered := make(chan struct{})
	s.clock = func() feedTime {
		// Hold the provider until every reader has entered load under the lock.
		if clocks.Add(1) == readers {
			close(entered)
		}
		return readFeedTime(time.Unix(1000, 0))
	}
	s.fetch = func(ctx context.Context, _ subscriptions.FetchConfig, _ subscriptions.Cache, _ time.Time) (subscriptions.Fetched, error) {
		calls.Add(1)
		select {
		case <-entered:
			q := subscriptions.Quota{Known: true, Limit: 10, Used: 10}
			return subscriptions.Fetched{Quota: q}, subscriptions.ErrExhausted
		case <-ctx.Done():
			return subscriptions.Fetched{}, ctx.Err()
		}
	}
	results := make(chan *httptest.ResponseRecorder, readers)
	for i := range readers {
		go func() { results <- request(s, byte(1+i%2)) }()
	}
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	for range readers {
		select {
		case reply := <-results:
			checkProjectionAge(t, reply, 204, "v1;quota=spent;expires=0", "0")
		case <-timer.C:
			t.Fatal("readers stalled waiting for the projection")
		}
	}
	if calls.Load() != 1 {
		t.Fatal("duplicate provider checks")
	}
}
