package subscriptions

import (
	"compress/gzip"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/egress"
)

var ErrFetch = errors.New("subscription_fetch_unavailable")
var ErrTLS = errors.New("subscription_tls_failed")
var ErrAccess = errors.New("subscription_access_denied")
var ErrRevoked = errors.New("subscription_access_revoked")
var ErrExpired = errors.New("subscription_expired")
var ErrExhausted = errors.New("quota_exhausted")
var ErrEmpty = errors.New("subscription_empty_response")
var ErrSize = errors.New("subscription_size_limit")

const subscriptionAgent = "SYN443-Subscription/1"

var subscriptionClientID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

type FetchConfig struct {
	URL             string
	Headers         map[string]string
	RedirectOrigins []string
	Network         egress.Options
	// ClientID opts into a provider-authorized virtual SYN443 client.
	// Never populate this from device identifiers or arbitrary headers.
	ClientID string `json:"-"`
	// Local address projections have a fixed service identity and never follow a redirect.
	AddressOnly bool `json:"-"`
}

func (FetchConfig) String() string   { return "SubscriptionFetch([redacted])" }
func (FetchConfig) GoString() string { return "SubscriptionFetch([redacted])" }

type Cache struct{ ETag, LastModified string }
type Quota struct {
	Known      bool   `json:"known"`
	Used       uint64 `json:"used"`
	Limit      uint64 `json:"limit"`
	ExpiresAt  int64  `json:"expiresAt"`
	ObservedAt int64  `json:"observedAt"`
}
type Fetched struct {
	Raw         []byte `json:"-"`
	Cache       Cache
	NotModified bool
	Quota       Quota
}

func (Fetched) String() string   { return "SubscriptionFetched([redacted])" }
func (Fetched) GoString() string { return "SubscriptionFetched([redacted])" }
func safeHeader(s string, max int) bool {
	return len(s) <= max && strings.IndexFunc(s, func(r rune) bool { return r < 32 && r != '\t' || r == 127 }) < 0
}
func origin(raw string) (string, error) {
	u, e := url.Parse(raw)
	if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || u.Opaque != "" || len(raw) > 8192 {
		return "", ErrInvalid
	}
	return "https://" + strings.ToLower(u.Host), nil
}

// Restriction is independent of the profile body. A malformed response
// cannot turn a confirmed expiry or spent quota into a parser failure.
func (q Quota) Restriction(now time.Time) error {
	if q.ExpiresAt > 0 && q.ExpiresAt <= now.Unix() {
		return ErrExpired
	}
	if q.Known && q.Limit > 0 && q.Used >= q.Limit {
		return ErrExhausted
	}
	return nil
}

func ParseQuota(raw string, now time.Time) (Quota, error) {
	q := Quota{ObservedAt: now.Unix()}
	if raw == "" {
		return q, nil
	}
	if len(raw) > 1024 {
		return q, ErrInvalid
	}
	fields := map[string]uint64{}
	for _, part := range strings.Split(raw, ";") {
		pair := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(pair) != 2 {
			return q, ErrInvalid
		}
		name := pair[0]
		if name != "upload" && name != "download" && name != "total" && name != "expire" {
			return q, ErrUnsupported
		}
		if _, ok := fields[name]; ok {
			return q, ErrInvalid
		}
		value := pair[1]
		if value == "" || len(value) > 20 || strings.Trim(value, "0123456789") != "" {
			return q, ErrInvalid
		}
		n, e := strconv.ParseUint(value, 10, 64)
		if e != nil {
			return q, ErrInvalid
		}
		fields[name] = n
	}
	up, u := fields["upload"]
	down, d := fields["download"]
	limit, l := fields["total"]
	if !u || !d || !l || up+down < up || fields["expire"] > 9007199254740991 {
		return q, ErrInvalid
	}
	q.Known = true
	q.Used = up + down
	q.Limit = limit
	q.ExpiresAt = int64(fields["expire"])
	return q, nil
}

// Fetch never includes URL, response text or credentials in an error. A caller
// owns source-specific backoff, expiry, immutable snapshots and promotion review.
func prepareFetch(config FetchConfig) (string, map[string]bool, http.Header, error) {
	initial, e := origin(config.URL)
	if e != nil || len(config.Headers) > 16 || len(config.RedirectOrigins) > 3 {
		return "", nil, nil, ErrInvalid
	}
	allowed := map[string]bool{initial: true}
	for _, raw := range config.RedirectOrigins {
		o, e := origin(raw)
		if e != nil || o != raw {
			return "", nil, nil, ErrInvalid
		}
		allowed[o] = true
	}
	headers := http.Header{}
	for k, v := range config.Headers {
		name := http.CanonicalHeaderKey(k)
		if name == "" || headers.Get(name) != "" || len(name) > 128 || !safeHeader(k, 128) || !safeHeader(v, 4096) || v == "" {
			return "", nil, nil, ErrInvalid
		}
		switch name {
		case "Authorization", "X-Api-Key", "User-Agent", "Accept":
		default:
			return "", nil, nil, ErrUnsupported
		}
		headers.Set(name, v)
	}
	if config.ClientID != "" {
		agent := headers.Get("User-Agent")
		if !subscriptionClientID.MatchString(config.ClientID) || agent != "" && agent != subscriptionAgent {
			return "", nil, nil, ErrInvalid
		}
		// Keep the virtual identity in the same one-way scope as credentials.
		headers.Set("X-HWID", config.ClientID)
	}
	return initial, allowed, headers, nil
}

// ValidateFetchConfig performs no DNS lookup or network request.
func ValidateFetchConfig(config FetchConfig) error {
	_, allowed, _, e := prepareFetch(config)
	if e != nil {
		return e
	}
	for endpoint := range allowed {
		tr, e := egress.NewTransport(endpoint, config.Network)
		if e != nil {
			return ErrInvalid
		}
		tr.CloseIdleConnections()
	}
	return nil
}

// One budget covers resolution, redirects and reading the complete response.
func withFetchDeadline(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, 30*time.Second)
}

func Fetch(ctx context.Context, config FetchConfig, cached Cache, now time.Time) (Fetched, error) {
	var result Fetched
	initial, allowed, headers, e := prepareFetch(config)
	if e != nil {
		return result, e
	}
	if !safeHeader(cached.ETag, 1024) || !safeHeader(cached.LastModified, 128) {
		return result, ErrInvalid
	}
	ctx, cancel := withFetchDeadline(ctx)
	defer cancel()
	current := config.URL
	redirected := false
	for redirects := 0; redirects <= 3; redirects++ {
		o, e := origin(current)
		if e != nil || !allowed[o] {
			return result, ErrAccess
		}
		if o != initial {
			// A redirect back to the source cannot restore its credentials.
			headers = nil
		}
		if headers == nil && config.ClientID != "" {
			// Do not forward the client ID reflected into a redirect URL either.
			target, err := url.PathUnescape(current)
			if err != nil || strings.Contains(strings.ToLower(target), config.ClientID) {
				return result, ErrAccess
			}
		}
		transport, e := egress.NewTransport(current, config.Network)
		if e != nil {
			return result, ErrAccess
		}
		defer transport.CloseIdleConnections()
		client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		req, e := http.NewRequestWithContext(ctx, "GET", current, nil)
		if e != nil {
			return result, ErrInvalid
		}
		req.Header.Set("Accept-Encoding", "gzip")
		for k, v := range headers {
			req.Header[k] = append([]string(nil), v...)
		}
		if config.ClientID != "" || config.AddressOnly {
			req.Header.Set("User-Agent", subscriptionAgent)
			if req.Header.Get("Accept") == "" {
				req.Header.Set("Accept", "*/*")
			}
		} else {
			// A custom device User-Agent never changes the legacy worker identity.
			req.Header.Set("User-Agent", "SYN443-Server/1")
		}
		if !redirected {
			if cached.ETag != "" {
				req.Header.Set("If-None-Match", cached.ETag)
			}
			if cached.LastModified != "" {
				req.Header.Set("If-Modified-Since", cached.LastModified)
			}
		}
		res, e := client.Do(req)
		if e != nil {
			if errors.Is(e, egress.ErrAddress) {
				return result, ErrAccess
			}
			var certificate *tls.CertificateVerificationError
			if errors.As(e, &certificate) {
				return result, ErrTLS
			}
			return result, ErrFetch
		}
		if res.StatusCode == 301 || res.StatusCode == 302 || res.StatusCode == 303 || res.StatusCode == 307 || res.StatusCode == 308 {
			location := res.Header.Get("Location")
			res.Body.Close()
			if config.AddressOnly || redirects == 3 || location == "" || len(location) > 8192 {
				return result, ErrAccess
			}
			u, e := url.Parse(location)
			if e != nil {
				return result, ErrAccess
			}
			current = req.URL.ResolveReference(u).String()
			redirected = true
			continue
		}
		if res.StatusCode != http.StatusOK && res.StatusCode != http.StatusNotModified && res.StatusCode != http.StatusNoContent {
			res.Body.Close()
			switch res.StatusCode {
			case 401, 403:
				return result, ErrAccess
			case 410:
				return result, ErrRevoked
			default:
				return result, ErrFetch
			}
		}
		// An ambiguous quota must not authorize reuse or retire a working source.
		if len(res.Header.Values("Subscription-Userinfo")) > 1 {
			res.Body.Close()
			return Fetched{}, ErrInvalid
		}
		result.Quota, e = ParseQuota(res.Header.Get("Subscription-Userinfo"), now)
		if e != nil {
			res.Body.Close()
			return Fetched{}, e
		}
		if e = result.Quota.Restriction(now); e != nil {
			res.Body.Close()
			if config.AddressOnly {
				// Return only the validated restriction. The projection cache
				// must distinguish missing evidence from confirmed renewal.
				return Fetched{Quota: result.Quota}, e
			}
			return Fetched{}, e
		}
		// A verified expiry can fall between the worker's two clock reads.
		// An empty or HTML response may carry this evidence, never validators
		// or candidate bytes. A failed read still has no usable result.
		var rejected Fetched
		if result.Quota.ExpiresAt > 0 {
			rejected.Quota = result.Quota
		}
		// A provider can still confirm expiry or exhaustion on a body-free
		// response. Its validators never describe the last usable snapshot.
		if res.StatusCode == http.StatusNoContent {
			res.Body.Close()
			return rejected, ErrEmpty
		}
		result.Cache = Cache{ETag: res.Header.Get("ETag"), LastModified: res.Header.Get("Last-Modified")}
		if !safeHeader(result.Cache.ETag, 1024) || !safeHeader(result.Cache.LastModified, 128) {
			res.Body.Close()
			return Fetched{}, ErrInvalid
		}
		if res.StatusCode == 304 {
			res.Body.Close()
			if redirected || cached.ETag == "" && cached.LastModified == "" {
				return Fetched{}, ErrInvalid
			}
			result.NotModified = true
			if result.Cache.ETag == "" {
				result.Cache.ETag = cached.ETag
			}
			if result.Cache.LastModified == "" {
				result.Cache.LastModified = cached.LastModified
			}
			return result, nil
		}
		// Cache validators belong to a resource URL, not just its HTTPS origin.
		// Redirected sources are fetched fully instead of rebinding old validators.
		if redirected {
			result.Cache = Cache{}
		}
		// A second field or an invalid declaration cannot turn an error
		// page into a usable candidate, even if the body resembles a URI.
		types := res.Header.Values("Content-Type")
		if len(types) > 1 || len(res.Header.Values("Content-Encoding")) > 1 {
			res.Body.Close()
			return Fetched{}, ErrInvalid
		}
		html := false
		if len(types) == 1 {
			kind, _, err := mime.ParseMediaType(types[0])
			major, minor, ok := strings.Cut(kind, "/")
			if err != nil || !ok || major == "*" || minor == "*" {
				res.Body.Close()
				return Fetched{}, ErrInvalid
			}
			html = kind == "text/html"
		}
		wire := &io.LimitedReader{R: res.Body, N: MaxBytes + 1}
		var reader io.Reader = wire
		var zipped *gzip.Reader
		encoding := strings.ToLower(strings.TrimSpace(res.Header.Get("Content-Encoding")))
		if encoding == "gzip" {
			zipped, e = gzip.NewReader(reader)
			if e != nil {
				res.Body.Close()
				return Fetched{}, ErrInvalid
			}
			reader = zipped
		} else if encoding != "" && encoding != "identity" {
			res.Body.Close()
			return Fetched{}, ErrUnsupported
		}
		if html {
			// Preserve a confirmed deadline only after a complete, bounded
			// representation, including gzip trailer and checksum validation.
			if rejected.Quota.Known {
				n, err := io.Copy(io.Discard, io.LimitReader(reader, MaxBytes+1))
				if err != nil || wire.N == 0 || n > MaxBytes {
					rejected = Fetched{}
				}
			}
			if zipped != nil {
				zipped.Close()
			}
			res.Body.Close()
			return rejected, ErrInvalid
		}
		raw, e := io.ReadAll(io.LimitReader(reader, MaxBytes+1))
		if zipped != nil {
			zipped.Close()
		}
		res.Body.Close()
		if wire.N == 0 || len(raw) > MaxBytes {
			return Fetched{}, ErrSize
		}
		if e != nil {
			return Fetched{}, ErrFetch
		}
		if len(strings.TrimSpace(string(raw))) == 0 {
			return rejected, ErrEmpty
		}
		if strings.HasPrefix(strings.TrimSpace(string(raw)), "<") {
			return rejected, ErrInvalid
		}
		result.Raw = raw
		return result, nil
	}
	return Fetched{}, ErrAccess
}
