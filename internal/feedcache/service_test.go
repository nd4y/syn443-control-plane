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
		if w.Code != http.StatusNotFound || w.Body.Len() != 0 || !strings.Contains(w.Header().Get("Cache-Control"), "no-store") {
			t.Fatal(w.Code)
		}
	}
}

func TestLimitedFeedCoalescesReadersAndRevalidates(t *testing.T) {
	s := service(t)
	now := time.Unix(10000, 0)
	s.clock = func() time.Time { return now }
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
		default:
			return subscriptions.Fetched{}, subscriptions.ErrAccess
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
	now = now.Add(24 * time.Hour)
	if request(s, 1).Code != 503 || calls.Load() != 5 {
		t.Fatal("credential retry after denial")
	}
}
func TestLimitedFeedStopsAtQuotaAndRejectsCold304(t *testing.T) {
	for _, cold := range []bool{false, true} {
		now := time.Unix(50000, 0)
		s := service(t)
		s.clock = func() time.Time { return now }
		count := 0
		s.fetch = func(context.Context, subscriptions.FetchConfig, subscriptions.Cache, time.Time) (subscriptions.Fetched, error) {
			count++
			return subscriptions.Fetched{Raw: []byte(line), NotModified: cold, Quota: subscriptions.Quota{ExpiresAt: now.Add(time.Minute).Unix()}}, nil
		}
		if ok := request(s, 1).Code == 200; ok == cold {
			t.Fatal("first reply")
		}
		now = now.Add(time.Minute)
		if request(s, 2).Code != 503 || count != 1 {
			t.Fatal("expired or no cached body")
		}
	}
}

func TestLimitedFeedPreservesExpiryAndCancellation(t *testing.T) {
	s := service(t)
	item := s.readers[sha256.Sum256(bytes.Repeat([]byte{1}, 32))]
	now := time.Unix(4000, 0)
	s.clock = func() time.Time { return now }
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
	if request(s, 1).Code != 503 || calls != 2 {
		t.Fatal("expiry cleared")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if data, ok := s.load(ctx, item); ok || data != nil {
		t.Fatal("canceled")
	}
}
