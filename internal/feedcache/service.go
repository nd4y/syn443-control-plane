// Package feedcache serves immutable address-only projections to devices with
// a local route plan. Neither a catalog session nor a provider URL can be
// obtained from this listener. Its sole consumer is a dedicated HTTPS ingress.
package feedcache

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/catalog"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/subscriptions"
)

const Path = "/v1/local/addresses"
const purpose = "syn443/limited-address-cache/v1"
const maxBytes = 256 << 10

var ErrInvalid = errors.New("invalid_address_cache")
var hexField = regexp.MustCompile("^[0-9a-f]{64}$")

type config struct {
	Version int      `json:"version"`
	Sources []source `json:"sources"`
}

// Only omission selects an unregistered feed.
type protectedCredential catalog.FetchCredential

func (protectedCredential) String() string     { return "Credential([redacted])" }
func (c protectedCredential) GoString() string { return c.String() }
func (c *protectedCredential) UnmarshalJSON(data []byte) error {
	cred, err := catalog.ReadFetchCredential(data)
	if err != nil {
		return ErrInvalid
	}
	*c = protectedCredential(cred)
	return nil
}

// Usage is a separate grant. An omitted grant never falls back to the
// first (or only) address reader. Reject null and empty explicit grants.
type usageReader string

func (reader *usageReader) UnmarshalJSON(raw []byte) error {
	if len(raw) != 66 || raw[0] != '"' || raw[65] != '"' || !hexField.Match(raw[1:65]) {
		return ErrInvalid
	}
	*reader = usageReader(raw[1:65])
	return nil
}

func (usageReader) String() string     { return "UsageReader([redacted])" }
func (r usageReader) GoString() string { return r.String() }

type source struct {
	Credential  protectedCredential `json:"credential"`
	Keys        []string            `json:"keys"`
	Readers     []string            `json:"readers"`
	Minutes     int                 `json:"minutes"`
	UsageReader usageReader         `json:"usageReader,omitempty"`
}

func (source) String() string     { return "Source([redacted])" }
func (s source) GoString() string { return s.String() }

// The sampling instant retains time.Now's monotonic clock for rate limits.
// Its wall reading must be independent: Time.Before and Sub silently prefer
// monotonic time when both arguments have it, even after a wall clock step.
type feedTime struct {
	instant time.Time
	wall    time.Time
}

func readFeedTime(t time.Time) feedTime {
	return feedTime{instant: t, wall: t.Round(0)}
}

func (t feedTime) regressed(last feedTime) bool {
	return t.instant.Before(last.instant) || t.wall.Before(last.wall)
}

// Retain both high-water marks after a clock change during a request.
// In particular, a later monotonic finish still starts the entire backoff.
func (t feedTime) clamp(last feedTime) feedTime {
	if t.instant.Before(last.instant) {
		t.instant = last.instant
	}
	if t.wall.Before(last.wall) {
		t.wall = last.wall
	}
	return t
}

func (t feedTime) age(start feedTime) time.Duration {
	if start.wall.IsZero() || start.instant.IsZero() || t.regressed(start) {
		return -1
	}
	return max(t.instant.Sub(start.instant), t.wall.Sub(start.wall))
}

type Service struct {
	readers map[[32]byte]*entry
	clock   func() feedTime
	fetch   func(context.Context, subscriptions.FetchConfig, subscriptions.Cache, time.Time) (subscriptions.Fetched, error)
}

func (Service) String() string     { return "AddressCache([redacted])" }
func (s Service) GoString() string { return s.String() }

type entry struct {
	config      subscriptions.FetchConfig
	keys        []string
	refresh     time.Duration
	usageReader *[32]byte

	mu          sync.Mutex
	busy        chan struct{}
	next        time.Time
	last        feedTime
	fetchedAt   feedTime
	expirySeen  feedTime
	spentSeen   feedTime
	freshExpiry bool
	data        []byte
	validators  subscriptions.Cache
	quota       subscriptions.Quota
	failures    uint
	revoked     bool
}

func (entry *entry) String() string   { return "CacheEntry([redacted])" }
func (entry *entry) GoString() string { return entry.String() }

func box(key string) (cipher.AEAD, error) {
	root, e := base64.StdEncoding.Strict().DecodeString(key)
	if e != nil || len(root) != 32 {
		return nil, ErrInvalid
	}
	defer clear(root)
	derivation := hmac.New(sha256.New, root)
	derivation.Write([]byte(purpose))
	derived := derivation.Sum(nil)
	defer clear(derived)
	block, e := aes.NewCipher(derived)
	if e != nil {
		return nil, ErrInvalid
	}
	return cipher.NewGCMWithRandomNonce(block)
}

// Seal is an offline operation on an owner-only source configuration. Only
// ciphertext is written. Reader capability preimages never enter this process.
func Seal(key string, raw []byte) ([]byte, error) {
	if _, e := parse(raw); e != nil {
		return nil, ErrInvalid
	}
	a, e := box(key)
	if e != nil {
		return nil, ErrInvalid
	}
	return a.Seal(nil, nil, raw, []byte(purpose)), nil
}

func Open(key string, sealed []byte) (*Service, error) {
	a, e := box(key)
	if e != nil || len(sealed) <= a.Overhead() || len(sealed) > maxBytes+a.Overhead() {
		return nil, ErrInvalid
	}
	raw, e := a.Open(nil, nil, sealed, []byte(purpose))
	if e != nil {
		return nil, ErrInvalid
	}
	defer clear(raw)
	return parse(raw)
}

func parse(raw []byte) (*Service, error) {
	var c config
	if len(raw) == 0 || len(raw) > maxBytes || identity.DecodeConfiguration(raw, &c) != nil || c.Version != 1 || len(c.Sources) < 1 || len(c.Sources) > 32 {
		return nil, ErrInvalid
	}
	srv := &Service{readers: make(map[[32]byte]*entry), clock: func() feedTime { return readFeedTime(time.Now()) }, fetch: subscriptions.Fetch}
	origins := map[string]bool{}
	ids := map[string]bool{}
	for _, s := range c.Sources {
		cred := catalog.FetchCredential(s.Credential)
		// An owner can opt into a precise private origin. No arbitrary request
		// headers, redirect destinations or source-provided roots are accepted.
		u, e := url.Parse(cred.URL)
		if e != nil || u.Hostname() == "" || u.Scheme != "https" || u.User != nil || u.Fragment != "" || u.Opaque != "" || u.RawFragment != "" || u.Port() != "" && u.Port() != "443" || len(cred.Headers) != 0 || len(cred.RedirectOrigins) != 0 || cred.RootCA != "" || len(cred.AllowedNetworks) > 4 {
			return nil, ErrInvalid
		}
		if origins[cred.URL] || cred.ClientID != "" && ids[cred.ClientID] {
			return nil, ErrInvalid
		}
		origins[cred.URL] = true
		ids[cred.ClientID] = true
		for _, network := range cred.AllowedNetworks {
			p, e := netip.ParsePrefix(network)
			if e != nil || !p.Addr().IsPrivate() || p.Bits() != p.Addr().BitLen() || p.Addr().Is4In6() || p.String() != network {
				return nil, ErrInvalid
			}
		}
		cfg, e := cred.Config(false)
		if e != nil || subscriptions.ValidateFetchConfig(cfg) != nil || len(s.Keys) == 0 || len(s.Keys) > 64 || len(s.Readers) == 0 || len(s.Readers) > 64 || s.Minutes < 60 || s.Minutes > 7*1440 {
			return nil, ErrInvalid
		}
		cfg.AddressOnly = true
		k := map[string]bool{}
		for _, id := range s.Keys {
			if !hexField.MatchString(id) || k[id] {
				return nil, ErrInvalid
			}
			k[id] = true
		}
		item := &entry{config: cfg, keys: s.Keys, refresh: time.Duration(s.Minutes) * time.Minute}
		for _, r := range s.Readers {
			if !hexField.MatchString(r) {
				return nil, ErrInvalid
			}
			data, _ := hex.DecodeString(r)
			digest := [32]byte(data)
			if srv.readers[digest] != nil {
				return nil, ErrInvalid
			}
			srv.readers[digest] = item
			if r == string(s.UsageReader) {
				item.usageReader = &digest
			}
		}
		if s.UsageReader != "" && item.usageReader == nil {
			return nil, ErrInvalid
		}
	}
	return srv, nil
}

func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if r.Method != "GET" || r.URL.Path != Path || r.URL.RawPath != "" || r.URL.ForceQuery || r.URL.RawQuery != "" || r.URL.IsAbs() || r.ContentLength != 0 || len(r.TransferEncoding) != 0 || len(r.Header.Values("Authorization")) != 1 || len(r.Header.Values("Origin")) != 0 || len(r.Header.Values("Cookie")) != 0 {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || len(token) != 43 {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	secret, e := base64.RawURLEncoding.Strict().DecodeString(token)
	if e != nil || len(secret) != 32 {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	id := sha256.Sum256(secret)
	clear(secret)
	item := s.readers[id]
	if item == nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	response := s.load(r.Context(), item)
	// The snapshot is shared. Check both the designated reader and its
	// request here, after authentication, never on a cache hit alone.
	if item.usageReader != nil && id == *item.usageReader && response.usage != "" {
		if accept := r.Header.Values("SYN443-Accept-Usage"); len(accept) == 1 && accept[0] == "v1" {
			w.Header().Set("SYN443-Feed-Usage", response.usage)
		}
	}
	if response.access != "" {
		w.Header().Set("SYN443-Feed-Access", response.access)
		if response.age != "" {
			w.Header().Set("SYN443-Feed-Age-Ms", response.age)
		}
		if response.bounds != "" {
			w.Header().Set("SYN443-Feed-Bounds-Ms", response.bounds)
		}
	}
	switch response.status {
	case http.StatusOK:
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Length", strconv.Itoa(len(response.data)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(response.data)
	case http.StatusNoContent, http.StatusGone:
		w.WriteHeader(response.status)
	default:
		w.Header().Set("Retry-After", "300")
		w.WriteHeader(http.StatusServiceUnavailable)
	}
}

// A response is a single snapshot. A concurrent reader cannot see the data of
// one revision and the access decision of another. Optional counters never
// change eligibility, deadlines, address bytes or validators.
type projection struct {
	status int
	data   []byte
	access string
	age    string
	bounds string
	usage  string
}

func (projection) String() string     { return "Projection([redacted])" }
func (p projection) GoString() string { return p.String() }

func spent(q subscriptions.Quota) bool {
	return q.Known && q.Limit > 0 && q.Used >= q.Limit
}

// Round up from the start of the provider request. Unknown age must be
// distinguishable from a fresh observation in the same millisecond.
func projectionAge(now, start feedTime, limit time.Duration) string {
	elapsed := now.age(start)
	if elapsed < 0 || elapsed > limit {
		return ""
	}
	return strconv.FormatInt((elapsed + time.Millisecond - 1).Milliseconds(), 10)
}

func (p *projection) forgetAges() {
	p.age = ""
	p.usage = ""
	if p.bounds != "" {
		p.bounds = "v1;quota=unknown;expires=unknown"
	}
}

func boundAge(age string) string {
	if age == "" {
		return "unknown"
	}
	return age
}

// A rejected projection may have shortened the old lease. A failure can
// still report that bound without returning addresses or affirming quota.
func (item *entry) unavailable(now feedTime) projection {
	p := projection{status: http.StatusServiceUnavailable}
	if item.quota.ExpiresAt > 0 {
		p.access = "v1;quota=unknown;expires=" + strconv.FormatInt(item.quota.ExpiresAt, 10)
		p.age = projectionAge(now, item.expirySeen, 7*24*time.Hour)
	}
	return p
}

// A successful 200/304 replaces quota, including the unknown case. A spent
// quota can outlive that response, so use the time of its own observation.
// Stop showing counters at the configured interval, including rounding up.
// A restriction, unlike a counter, is never lifted merely by age.
func (item *entry) usage(now, observed feedTime) string {
	q := item.quota
	if item.usageReader == nil || !q.Known || q.ExpiresAt > 0 && q.ExpiresAt <= now.wall.Unix() {
		return ""
	}
	age := projectionAge(now, observed, item.refresh-time.Millisecond)
	if age == "" {
		return ""
	}
	return "v1;used=" + strconv.FormatUint(q.Used, 10) + ";total=" + strconv.FormatUint(q.Limit, 10) + ";ageMs=" + age
}

func (item *entry) snapshot(now feedTime) projection {
	if item.revoked {
		return projection{status: http.StatusGone}
	}
	state := "unknown"
	if spent(item.quota) {
		state = "spent"
	} else if item.quota.Known {
		state = "ok"
	}
	expiry := strconv.FormatInt(item.quota.ExpiresAt, 10)
	access := "v1;quota=" + state + ";expires=" + expiry
	if item.quota.Restriction(now.wall) != nil {
		const maxAge = 7 * 24 * time.Hour
		p := projection{status: http.StatusNoContent, access: access}
		if !spent(item.quota) {
			p.age = projectionAge(now, item.expirySeen, maxAge)
			return p
		}
		p.usage = item.usage(now, item.spentSeen)
		quotaAge := projectionAge(now, item.spentSeen, maxAge)
		if item.quota.ExpiresAt == 0 {
			p.age = quotaAge
			return p
		}
		// A fresh restriction must survive a newer direct fetch that superseded
		// only the other restriction. Keep the conservative age for old readers.
		expiryAge := projectionAge(now, item.expirySeen, maxAge)
		p.bounds = "v1;quota=" + boundAge(quotaAge) + ";expires=" + boundAge(expiryAge)
		if quotaAge != "" && expiryAge != "" {
			p.age = expiryAge
			if now.age(item.spentSeen) > now.age(item.expirySeen) {
				p.age = quotaAge
			}
		}
		return p
	}
	if item.failures != 0 || len(item.data) == 0 {
		return item.unavailable(now)
	}
	// A new 200/304 without an explicit expiry may refresh the addresses,
	// but the deadline we still enforce locally is not a new renewal.
	if !item.freshExpiry && item.quota.ExpiresAt > 0 {
		access = "v1;quota=" + state + ";expires=0;ceiling=" + expiry
	}
	age := projectionAge(now, item.fetchedAt, 7*24*time.Hour+time.Minute)
	if age == "" {
		return item.unavailable(now)
	}
	return projection{status: http.StatusOK, data: item.data, access: access, age: age, usage: item.usage(now, item.fetchedAt)}
}

// A missing deadline cannot extend an earlier one. A new approved projection
// and affirmative evidence are both required to retire a restriction.
func (item *entry) reconcile(q subscriptions.Quota, started, now feedTime, err error) error {
	prior := item.quota
	reported := q.ExpiresAt
	confirmed := err == nil || errors.Is(err, subscriptions.ErrExpired) || errors.Is(err, subscriptions.ErrExhausted)
	if q.ExpiresAt == 0 {
		q.ExpiresAt = prior.ExpiresAt
	}
	if err == nil {
		if spent(prior) && !q.Known {
			err = subscriptions.ErrExhausted
		} else {
			err = q.Restriction(now.wall)
		}
		if err == nil {
			if reported > 0 {
				item.expirySeen = started
			}
			item.spentSeen = feedTime{}
			item.quota = q
			return nil
		}
	}
	// A rejected body can shorten a deadline or confirm exhaustion, but
	// cannot authorize an extension, even if the quota and expiry changed.
	if spent(q) {
		item.quota = q
		item.spentSeen = started
	}
	if reported > 0 && (prior.ExpiresAt == 0 || reported < prior.ExpiresAt || reported == prior.ExpiresAt && confirmed) {
		item.expirySeen = started
	}
	if prior.ExpiresAt > 0 && (q.ExpiresAt == 0 || prior.ExpiresAt < q.ExpiresAt) {
		q.ExpiresAt = prior.ExpiresAt
	}
	item.quota.ExpiresAt = q.ExpiresAt
	return err
}

func (s *Service) load(ctx context.Context, item *entry) projection {
	unavailable := projection{status: http.StatusServiceUnavailable}
	for {
		item.mu.Lock()
		now := s.clock()
		if ctx.Err() != nil {
			item.mu.Unlock()
			return unavailable
		}
		if now.regressed(item.last) {
			// A clock rollback cannot make an earlier denial disappear.
			p := item.snapshot(item.last)
			if p.status == http.StatusOK {
				p = item.unavailable(item.last)
			}
			item.mu.Unlock()
			p.forgetAges()
			return p
		}
		if ready := item.busy; ready != nil {
			item.mu.Unlock()
			select {
			case <-ctx.Done():
				return unavailable
			case <-ready:
				continue
			}
		}
		item.last = now
		if item.quota.Restriction(now.wall) != nil {
			item.data = nil
			item.validators = subscriptions.Cache{}
		}
		if item.revoked || now.instant.Before(item.next) {
			p := item.snapshot(now)
			item.mu.Unlock()
			return p
		}
		cached := item.validators
		item.busy = make(chan struct{})
		item.mu.Unlock()
		step, cancel := context.WithTimeout(ctx, 12*time.Second)
		result, err := s.fetch(step, item.config, cached, now.wall)
		cancel()
		var body []byte
		if err == nil && !result.NotModified {
			body, err = subscriptions.ProjectAddresses(result.Raw, item.keys)
		}
		clear(result.Raw)
		item.mu.Lock()
		started := now
		finished := s.clock()
		if finished.regressed(now) {
			if err == nil {
				err = ErrInvalid
			}
			started = feedTime{}
			finished = finished.clamp(now)
		}
		item.last = finished
		if err == nil && result.NotModified {
			if len(item.data) == 0 || cached.ETag == "" && cached.LastModified == "" || item.quota.Restriction(finished.wall) != nil {
				err = ErrInvalid
				result.Quota = subscriptions.Quota{}
			}
			body = item.data
		}
		err = item.reconcile(result.Quota, started, finished, err)
		if err != nil {
			item.failures++
			delay := min(time.Duration(1<<min(item.failures-1, 4))*5*time.Minute, item.refresh)
			// A hard denial never results in a fast retry. Only a 410 is
			// terminal. A normal scheduled read can prove renewal later.
			item.revoked = errors.Is(err, subscriptions.ErrRevoked)
			if errors.Is(err, subscriptions.ErrAccess) || item.quota.Restriction(finished.wall) != nil {
				delay = item.refresh
			}
			item.next = finished.instant.Add(delay)
			item.validators = subscriptions.Cache{}
			item.data = nil
		} else {
			item.fetchedAt = now
			item.freshExpiry = result.Quota.ExpiresAt > 0
			item.data, item.validators = body, result.Cache
			item.next = finished.instant.Add(item.refresh)
			item.failures = 0
		}
		answer := item.snapshot(finished)
		if started.wall.IsZero() {
			answer.forgetAges()
		}
		close(item.busy)
		item.busy = nil
		item.mu.Unlock()
		return answer
	}
}
