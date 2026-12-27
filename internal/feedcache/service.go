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

type source struct {
	Credential protectedCredential `json:"credential"`
	Keys       []string            `json:"keys"`
	Readers    []string            `json:"readers"`
	Minutes    int                 `json:"minutes"`
}

func (source) String() string     { return "Source([redacted])" }
func (s source) GoString() string { return s.String() }

type Service struct {
	readers map[[32]byte]*entry
	clock   func() time.Time
	fetch   func(context.Context, subscriptions.FetchConfig, subscriptions.Cache, time.Time) (subscriptions.Fetched, error)
}

func (Service) String() string     { return "AddressCache([redacted])" }
func (s Service) GoString() string { return s.String() }

type entry struct {
	config  subscriptions.FetchConfig
	keys    []string
	refresh time.Duration

	mu         sync.Mutex
	busy       chan struct{}
	next       time.Time
	last       time.Time
	data       []byte
	validators subscriptions.Cache
	quota      subscriptions.Quota
	failures   uint
	denied     bool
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
	srv := &Service{readers: make(map[[32]byte]*entry), clock: time.Now, fetch: subscriptions.Fetch}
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
	raw, ok := s.load(r.Context(), item)
	if !ok {
		w.Header().Set("Retry-After", "300")
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(raw)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

func (s *Service) load(ctx context.Context, item *entry) ([]byte, bool) {
	for {
		item.mu.Lock()
		now := s.clock()
		if ctx.Err() != nil || item.denied || now.Before(item.last) || item.quota.Restriction(now) != nil {
			item.mu.Unlock()
			return nil, false
		}
		if ready := item.busy; ready != nil {
			item.mu.Unlock()
			select {
			case <-ctx.Done():
				return nil, false
			case <-ready:
				continue
			}
		}
		if now.Before(item.next) {
			data, ok := item.data, item.failures == 0 && len(item.data) > 0
			item.mu.Unlock()
			return data, ok
		}
		cached := item.validators
		item.busy = make(chan struct{})
		item.mu.Unlock()
		step, cancel := context.WithTimeout(ctx, 12*time.Second)
		result, err := s.fetch(step, item.config, cached, now)
		cancel()
		var body []byte
		if err == nil && !result.NotModified {
			body, err = subscriptions.ProjectAddresses(result.Raw, item.keys)
		}
		clear(result.Raw)
		item.mu.Lock()
		finished := s.clock()
		item.last = now
		if finished.Before(now) {
			err = ErrInvalid
		}
		if err == nil && result.NotModified {
			if len(item.data) == 0 || cached.ETag == "" && cached.LastModified == "" {
				err = ErrInvalid
			}
			body = item.data
		}
		if result.Quota.ExpiresAt == 0 {
			result.Quota.ExpiresAt = item.quota.ExpiresAt
		}
		if err == nil {
			err = result.Quota.Restriction(finished)
		}
		if err != nil {
			item.failures++
			item.next = finished.Add(min(time.Duration(1<<min(item.failures-1, 4))*5*time.Minute, item.refresh))
			item.validators = subscriptions.Cache{}
			item.denied = errors.Is(err, subscriptions.ErrRevoked) || errors.Is(err, subscriptions.ErrExpired) || errors.Is(err, subscriptions.ErrExhausted) || errors.Is(err, subscriptions.ErrAccess)
			if item.denied {
				item.data = nil
			}
		} else {
			item.data, item.validators, item.quota = body, result.Cache, result.Quota
			item.next = finished.Add(item.refresh)
			item.failures = 0
		}
		close(item.busy)
		item.busy = nil
		item.mu.Unlock()
		return body, err == nil
	}
}
