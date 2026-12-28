package subscriptions

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/egress"
)

var fetchNow = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

func fetchFixture(t *testing.T, handler http.HandlerFunc) (FetchConfig, *httptest.Server) {
	t.Helper()
	s := httptest.NewUnstartedServer(handler)
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	s.StartTLS()
	t.Cleanup(s.Close)
	roots := x509.NewCertPool()
	roots.AddCert(s.Certificate())
	return FetchConfig{URL: s.URL, Network: egress.Options{Roots: roots, Fixture: true, Networks: []netip.Prefix{netip.PrefixFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), 32)}}}, s
}
func TestFetchDeadlineHonoursEarlierParent(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, limit := range []time.Duration{time.Minute, 3 * time.Second} {
			parent, stop := context.WithTimeout(t.Context(), limit)
			start := time.Now()
			ctx, cancel := withFetchDeadline(parent)
			want := min(limit, 30*time.Second)
			if deadline, ok := ctx.Deadline(); !ok || deadline.Sub(start) != want {
				t.Fatal("fetch changed the total time budget")
			}
			time.Sleep(want - time.Nanosecond)
			if ctx.Err() != nil {
				t.Fatal("fetch expired early")
			}
			<-ctx.Done()
			if ctx.Err() != context.DeadlineExceeded || time.Since(start) != want {
				t.Fatal("late or unrelated cancellation")
			}
			cancel()
			stop()
		}
	})
}

func TestHTTPSGzipQuotaAndConditionalCache(t *testing.T) {
	calls := atomic.Int32{}
	config, _ := fetchFixture(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Header.Get("Authorization") != "Bearer synthetic-source-token" {
			t.Error("authorization missing")
		}
		if r.Header.Get("Accept-Encoding") != "gzip" {
			t.Error("unsupported encoding negotiation")
		}
		w.Header().Set("ETag", `"synthetic-version"`)
		w.Header().Set("Subscription-Userinfo", "upload=10; download=20; total=1000; expire=0")
		if r.Header.Get("If-None-Match") == `"synthetic-version"` {
			w.WriteHeader(304)
			return
		}
		w.Header().Set("Content-Encoding", "gzip")
		z := gzip.NewWriter(w)
		io.WriteString(z, "http://proxy.example.invalid:443")
		z.Close()
	})
	config.Headers = map[string]string{"Authorization": "Bearer synthetic-source-token"}
	first, e := Fetch(context.Background(), config, Cache{}, fetchNow)
	if e != nil || len(first.Raw) == 0 || first.NotModified || !first.Quota.Known || first.Quota.Used != 30 {
		t.Fatal("gzip/quota fetch")
	}
	second, e := Fetch(context.Background(), config, first.Cache, fetchNow)
	if e != nil || !second.NotModified || len(second.Raw) != 0 || calls.Load() != 2 {
		t.Fatal("conditional cache")
	}
	if bytes.Contains([]byte(fmt.Sprintf("%v %#v %v %#v", config, config, first, first)), []byte("synthetic-source-token")) {
		t.Fatal("fetch formatting disclosed credential")
	}
}

func TestLastModifiedOnlySurvivesConditionalRevalidation(t *testing.T) {
	const body = "http://proxy.example.invalid:443"
	modified := fetchNow.Add(-time.Hour).Format(http.TimeFormat)
	var calls atomic.Int32
	config, _ := fetchFixture(t, func(w http.ResponseWriter, r *http.Request) {
		if len(r.Header.Values("If-None-Match")) != 0 {
			t.Error("sent an entity tag that the provider never supplied")
		}
		since := r.Header.Values("If-Modified-Since")
		if calls.Add(1) == 1 {
			if len(since) != 0 {
				t.Error("first request was conditional")
			}
			w.Header().Set("Last-Modified", modified)
			io.WriteString(w, body)
			return
		}
		if len(since) != 1 || since[0] != modified {
			t.Error("request lost the provider's modification date")
		}
		// The provider does not repeat its validator on a 304.
		w.WriteHeader(http.StatusNotModified)
	})
	first, err := Fetch(t.Context(), config, Cache{}, fetchNow)
	if err != nil || first.NotModified || string(first.Raw) != body || first.Cache != (Cache{LastModified: modified}) {
		t.Fatal("missing initial Last-Modified response", err)
	}
	cache := first.Cache
	for i := 1; i <= 2; i++ {
		next, err := Fetch(t.Context(), config, cache, fetchNow.Add(time.Duration(i)*time.Minute))
		if err != nil || !next.NotModified || len(next.Raw) != 0 || next.Cache != first.Cache {
			t.Fatal("conditional response changed the validator or supplied a body", i, err)
		}
		cache = next.Cache
	}
	if calls.Load() != 3 {
		t.Fatal("expected one full download and two conditional requests")
	}
}

func TestFetchFailuresNeverReturnBodyOrURL(t *testing.T) {
	for _, c := range []struct {
		status                      int
		body, contentType, encoding string
		want                        error
	}{
		{401, "synthetic-source-body-denied", "text/plain", "", ErrAccess}, {403, "synthetic-source-body-denied", "text/plain", "", ErrAccess}, {410, "synthetic-source-body-revoked", "text/plain", "", ErrRevoked}, {500, "synthetic-source-body-retry", "text/plain", "", ErrFetch},
		{200, "", "text/plain", "", ErrEmpty}, {200, "   ", "text/plain", "", ErrEmpty}, {200, "<html>synthetic</html>", "text/plain", "", ErrInvalid}, {200, "not html", "text/html", "", ErrInvalid},
		{200, "synthetic", "text/plain", "br", ErrUnsupported}, {200, "broken-gzip", "text/plain", "gzip", ErrInvalid}, {304, "", "text/plain", "", ErrInvalid},
	} {
		config, _ := fetchFixture(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", c.contentType)
			if c.encoding != "" {
				w.Header().Set("Content-Encoding", c.encoding)
			}
			w.WriteHeader(c.status)
			io.WriteString(w, c.body)
		})
		p, e := Fetch(context.Background(), config, Cache{}, fetchNow)
		if !errors.Is(e, c.want) || len(p.Raw) != 0 {
			t.Fatal("failure classification")
		}
		if strings.Contains(e.Error(), config.URL) || strings.Contains(e.Error(), c.body) && c.body != "" {
			t.Fatal("untrusted response escaped fixed errors")
		}
	}
}
func TestEmptySourceChecksRestrictionsBeforeQuarantineWithoutReplacingValidators(t *testing.T) {
	expired := fmt.Sprintf("upload=1;download=2;total=0;expire=%d", fetchNow.Unix()-1)
	for _, code := range []int{http.StatusOK, http.StatusNoContent} {
		for _, test := range []struct {
			headers []string
			want    error
		}{
			{nil, ErrEmpty},
			{[]string{"upload=1;download=2;total=4"}, ErrEmpty},
			{[]string{expired}, ErrExpired},
			{[]string{"upload=1;download=2;total=3"}, ErrExhausted},
			{[]string{"upload=1"}, ErrInvalid},
			{[]string{expired, "upload=1;download=2;total=4"}, ErrInvalid},
		} {
			config, _ := fetchFixture(t, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("ETag", `"never-adopt"`)
				for _, value := range test.headers {
					w.Header().Add("Subscription-Userinfo", value)
				}
				w.WriteHeader(code)
			})
			got, err := Fetch(context.Background(), config, Cache{ETag: `"previous"`}, fetchNow)
			if !errors.Is(err, test.want) || len(got.Raw) != 0 || got.NotModified || got.Cache != (Cache{}) {
				t.Fatalf("status %d got %v, want %v without a candidate or new validators", code, err, test.want)
			}
		}
	}
}

func TestFetchRetainsOnlyConfirmedExpiryOnRejectedBody(t *testing.T) {
	expires := fetchNow.Add(time.Second)
	header := fmt.Sprintf("upload=1;download=2;total=4;expire=%d", expires.Unix())
	for _, tc := range []struct {
		name              string
		status            int
		contentType, body string
		headers           []string
		truncated         bool
		want              error
		retain            bool
	}{
		{"empty", 200, "text/plain", "", []string{header}, false, ErrEmpty, true},
		{"whitespace", 200, "text/plain", " \n", []string{header}, false, ErrEmpty, true},
		{"no-content", 204, "", "", []string{header}, false, ErrEmpty, true},
		{"html-type", 200, "text/html", "rejected", []string{header}, false, ErrInvalid, true},
		{"html-body", 200, "text/plain", "<html>", []string{header}, false, ErrInvalid, true},
		{"duplicate", 204, "", "", []string{header, header}, false, ErrInvalid, false},
		{"malformed", 200, "text/html", "rejected", []string{header + ";expire=1"}, false, ErrInvalid, false},
		{"no-expiry", 200, "text/plain", "", []string{"upload=1;download=2;total=4"}, false, ErrEmpty, false},
		{"unauthorized", 401, "text/plain", "", []string{header}, false, ErrAccess, false},
		{"interrupted", 200, "text/plain", "<html>", []string{header}, true, ErrFetch, false},
		{"interrupted-html", 200, "text/html", "<html>", []string{header}, true, ErrInvalid, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config, _ := fetchFixture(t, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", tc.contentType)
				w.Header().Set("ETag", `"never-adopt"`)
				w.Header().Set("Last-Modified", fetchNow.Format(http.TimeFormat))
				for _, value := range tc.headers {
					w.Header().Add("Subscription-Userinfo", value)
				}
				if tc.truncated {
					w.Header().Set("Content-Length", "100")
				}
				w.WriteHeader(tc.status)
				if tc.body != "" {
					_, _ = io.WriteString(w, tc.body)
				}
			})
			got, err := Fetch(t.Context(), config, Cache{ETag: `"previous"`}, fetchNow)
			if !errors.Is(err, tc.want) || got.Raw != nil || got.NotModified || got.Cache != (Cache{}) {
				t.Fatal("rejected response supplied a candidate, validators or the wrong error", err)
			}
			if tc.retain {
				want := Quota{Known: true, Used: 3, Limit: 4, ExpiresAt: expires.Unix(), ObservedAt: fetchNow.Unix()}
				if got.Quota != want || got.Quota.Restriction(fetchNow) != nil || got.Quota.Restriction(expires) != ErrExpired {
					t.Fatal("lost or premature provider expiry")
				}
			} else if got.Quota != (Quota{}) {
				t.Fatal("unconfirmed reply supplied an expiry")
			}
		})
	}
}

func TestFetchRejectsAmbiguousMediaAndChecksCompressedHTML(t *testing.T) {
	expires := fetchNow.Add(time.Second)
	header := fmt.Sprintf("upload=0;download=1;total=5;expire=%d", expires.Unix())
	uri := []byte("http://provider.example.invalid:443")
	compress := func(data []byte) []byte {
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		if _, err := gz.Write(data); err != nil {
			t.Fatal(err)
		}
		if err := gz.Close(); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}
	zipped := compress(uri)
	corrupt := bytes.Clone(zipped)
	corrupt[len(corrupt)-8] ^= 1
	html := []string{"TEXT/HTML; charset=utf-8"}
	for _, tc := range []struct {
		name        string
		types       []string
		encodings   []string
		wire        []byte
		keepExpiry  bool
		keepProfile bool
	}{
		{"two-types", []string{"text/plain", "text/html"}, nil, uri, false, false},
		{"reverse-types", []string{"text/html", "text/plain"}, nil, uri, false, false},
		{"combined", []string{"text/plain,text/html"}, nil, uri, false, false},
		{"bad-param", []string{"text/plain; charset="}, nil, uri, false, false},
		{"missing-subtype", []string{"text"}, nil, uri, false, false},
		{"wildcard", []string{"text/*"}, nil, uri, false, false},
		{"two-encodings", []string{"text/plain"}, []string{"identity", "gzip"}, uri, false, false},
		{"quoted-comma", []string{"text/plain; note=\"a,b\""}, nil, uri, true, true},
		{"gzip-html", html, []string{"gzip"}, zipped, true, false},
		{"bad-crc", html, []string{"gzip"}, corrupt, false, false},
		{"truncated", html, []string{"gzip"}, zipped[:len(zipped)-1], false, false},
		{"expanded", html, []string{"gzip"}, compress(bytes.Repeat([]byte("a"), MaxBytes+1)), false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config, _ := fetchFixture(t, func(w http.ResponseWriter, r *http.Request) {
				for _, value := range tc.types {
					w.Header().Add("Content-Type", value)
				}
				for _, value := range tc.encodings {
					w.Header().Add("Content-Encoding", value)
				}
				w.Header().Set("Subscription-Userinfo", header)
				w.Header().Set("ETag", "candidate")
				_, _ = w.Write(tc.wire)
			})
			got, err := Fetch(t.Context(), config, Cache{}, fetchNow)
			if tc.keepProfile {
				if err != nil || !bytes.Equal(got.Raw, uri) || got.Cache.ETag != "candidate" {
					t.Fatal("unambiguous representation rejected", err)
				}
			} else if !errors.Is(err, ErrInvalid) || len(got.Raw) != 0 || got.NotModified || got.Cache != (Cache{}) {
				t.Fatal("unusable representation changed the candidate or validators", err)
			}
			if tc.keepExpiry {
				if !got.Quota.Known || got.Quota.ExpiresAt != expires.Unix() {
					t.Fatal("confirmed deadline missing")
				}
			} else if got.Quota != (Quota{}) {
				t.Fatal("invalid representation retained new quota")
			}
		})
	}
}

func TestFetchAcceptsExactBodyLimit(t *testing.T) {
	for _, encoding := range []string{"identity", "gzip"} {
		t.Run(encoding, func(t *testing.T) {
			body := bytes.Repeat([]byte("a"), MaxBytes)
			config, _ := fetchFixture(t, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Encoding", encoding)
				var writer io.Writer = w
				if encoding == "gzip" {
					gz := gzip.NewWriter(w)
					defer gz.Close()
					writer = gz
				}
				_, _ = writer.Write(body)
			})
			got, err := Fetch(t.Context(), config, Cache{}, fetchNow)
			if err != nil || !bytes.Equal(got.Raw, body) {
				t.Fatal("exact decoded body limit was not preserved", err)
			}
		})
	}
}

func TestFetchEnforcesCompressedLimitIndependently(t *testing.T) {
	// Pad a valid stored gzip member to an exact wire size without increasing
	// the decoded body. A single extra byte must not become a successful EOF.
	body := bytes.Repeat([]byte("x"), MaxBytes-4096)
	encode := func(padding int) []byte {
		var buf bytes.Buffer
		gz, err := gzip.NewWriterLevel(&buf, gzip.NoCompression)
		if err != nil {
			t.Fatal(err)
		}
		gz.Extra = make([]byte, padding)
		if _, err = gz.Write(body); err != nil {
			t.Fatal(err)
		}
		if err = gz.Close(); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}
	padding := MaxBytes - len(encode(1)) + 1
	if padding < 1 || padding > 65534 {
		t.Fatal("invalid gzip fixture size")
	}
	for _, extra := range []int{0, 1} {
		wire := encode(padding + extra)
		if len(wire) != MaxBytes+extra {
			t.Fatal("unexpected wire size")
		}
		config, _ := fetchFixture(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Encoding", "gzip")
			_, _ = w.Write(wire)
		})
		got, err := Fetch(t.Context(), config, Cache{}, fetchNow)
		if extra == 0 {
			if err != nil || !bytes.Equal(got.Raw, body) {
				t.Fatal("valid compressed boundary failed", err)
			}
		} else if !errors.Is(err, ErrSize) || len(got.Raw) != 0 {
			t.Fatal("oversized compressed response released data", err)
		}
	}
}

func TestSourceSizeAndCompressedBombAreBounded(t *testing.T) {
	for _, compressed := range []bool{false, true} {
		config, _ := fetchFixture(t, func(w http.ResponseWriter, r *http.Request) {
			var out io.Writer = w
			var zipped *gzip.Writer
			if compressed {
				w.Header().Set("Content-Encoding", "gzip")
				zipped = gzip.NewWriter(w)
				out = zipped
			}
			io.Copy(out, strings.NewReader(strings.Repeat("a", MaxBytes+1)))
			if zipped != nil {
				zipped.Close()
			}
		})
		p, e := Fetch(context.Background(), config, Cache{}, fetchNow)
		if !errors.Is(e, ErrSize) || len(p.Raw) != 0 {
			t.Fatal("body/decompression size limit")
		}
	}
}
func TestServerFetchKeepsItsIdentityAcrossRedirects(t *testing.T) {
	const body = "synthetic-profile"
	var calls atomic.Int32
	check := func(r *http.Request, step int32, authenticated bool) {
		t.Helper()
		if calls.Add(1) != step || r.Method != http.MethodGet {
			t.Error("unexpected fetch sequence")
		}
		if ua := r.Header.Values("User-Agent"); len(ua) != 1 || ua[0] != "SYN443-Server/1" {
			t.Error("server used a device identity")
		}
		if r.Header.Values("X-HWID") != nil || r.Header.Values("Referer") != nil {
			t.Error("unexpected hardware or referring address header")
		}
		if authenticated {
			if r.Header.Get("Authorization") != "Bearer synthetic" || r.Header.Get("X-API-Key") != "synthetic" {
				t.Error("missing original credentials")
			}
		} else if r.Header.Values("Authorization") != nil || r.Header.Values("X-API-Key") != nil {
			t.Error("source credentials escaped their redirect scope")
		}
		if step == 1 {
			if r.Header.Get("If-None-Match") != `"original"` {
				t.Error("original cache validator missing")
			}
		} else if r.Header.Values("If-None-Match") != nil {
			t.Error("redirect reused an original validator")
		}
	}
	var returnURL atomic.Value
	other, peer := fetchFixture(t, func(w http.ResponseWriter, r *http.Request) {
		check(r, 3, false)
		w.Header().Set("Location", returnURL.Load().(string))
		w.WriteHeader(http.StatusTemporaryRedirect)
	})
	config, _ := fetchFixture(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			check(r, 1, true)
			w.Header().Set("Location", "/same")
			w.WriteHeader(http.StatusFound)
		case "/same":
			check(r, 2, true)
			w.Header().Set("Location", other.URL)
			w.WriteHeader(http.StatusFound)
		case "/return":
			check(r, 4, false)
			w.Header().Set("ETag", `"redirected"`)
			io.WriteString(w, body)
		default:
			t.Error("unexpected subscription path")
			w.WriteHeader(http.StatusNotFound)
		}
	})
	returnURL.Store(config.URL + "/return")
	config.Network.Roots.AddCert(peer.Certificate())
	config.RedirectOrigins = []string{other.URL}
	config.Headers = map[string]string{"uSeR-aGeNt": "SyntheticMobile/1", "Authorization": "Bearer synthetic", "X-API-Key": "synthetic"}
	if err := ValidateFetchConfig(config); err != nil {
		t.Fatal("a device credential must still accept a custom user agent")
	}
	got, err := Fetch(t.Context(), config, Cache{ETag: `"original"`}, fetchNow)
	if err != nil || calls.Load() != 4 || string(got.Raw) != body || got.Cache != (Cache{}) || got.NotModified {
		t.Fatal("expected a full response after three redirects")
	}
	if config.Headers["uSeR-aGeNt"] != "SyntheticMobile/1" || len(config.Headers) != 3 {
		t.Fatal("server request mutated the device credential")
	}
}

func TestServerFetchRejectsHardwareHeadersBeforeNetwork(t *testing.T) {
	var calls atomic.Int32
	config, _ := fetchFixture(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusNoContent)
	})
	for _, key := range []string{"X-HWID", "x-hWiD", "HWID", "X-Device-ID"} {
		config.Headers = map[string]string{key: "synthetic", "User-Agent": "SyntheticMobile/1"}
		if !errors.Is(ValidateFetchConfig(config), ErrUnsupported) {
			t.Fatal("hardware header passed credential validation")
		}
		got, err := Fetch(t.Context(), config, Cache{}, fetchNow)
		if !errors.Is(err, ErrUnsupported) || len(got.Raw) != 0 || calls.Load() != 0 {
			t.Fatal("hardware header reached the provider")
		}
	}
}

func TestRedirectValidationAndNoCrossOriginCredentialOrCache(t *testing.T) {
	seen := atomic.Int32{}
	other, otherServer := fetchFixture(t, func(w http.ResponseWriter, r *http.Request) {
		seen.Add(1)
		if r.Header.Get("Authorization") != "" || r.Header.Get("If-None-Match") != "" {
			t.Error("cross-origin credential or cache")
		}
		w.Header().Set("ETag", `"not-an-original-url-validator"`)
		io.WriteString(w, "synthetic-profile")
	})
	config, _ := fetchFixture(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", other.URL)
		w.WriteHeader(302)
	})
	config.Network.Roots.AddCert(otherServer.Certificate())
	config.Headers = map[string]string{"Authorization": "Bearer synthetic-source-token"}
	if _, e := Fetch(context.Background(), config, Cache{ETag: `"original"`}, fetchNow); !errors.Is(e, ErrAccess) || seen.Load() != 0 {
		t.Fatal("unapproved redirect")
	}
	config.RedirectOrigins = []string{other.URL}
	p, e := Fetch(context.Background(), config, Cache{ETag: `"original"`}, fetchNow)
	if e != nil || seen.Load() != 1 || len(p.Raw) == 0 || p.Cache.ETag != "" {
		t.Fatal("approved origin or URL cache binding")
	}
}
func TestRedirectCycleAndUnsolicited304CannotRebindCache(t *testing.T) {
	calls := atomic.Int32{}
	config, _ := fetchFixture(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Location", "/again")
		w.WriteHeader(302)
	})
	if _, e := Fetch(context.Background(), config, Cache{}, fetchNow); !errors.Is(e, ErrAccess) || calls.Load() != 4 {
		t.Fatal("redirect bound")
	}
	config, _ = fetchFixture(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			w.Header().Set("Location", "/new-resource")
			w.WriteHeader(302)
			return
		}
		if r.Header.Get("If-None-Match") != "" {
			t.Error("cache header rebound to another URL")
		}
		w.WriteHeader(304)
	})
	if _, e := Fetch(context.Background(), config, Cache{ETag: `"old-resource"`}, fetchNow); !errors.Is(e, ErrInvalid) {
		t.Fatal("unsolicited new-resource cache hit")
	}
}
func TestQuotaExpiryOverflowDuplicatesAndUnknown(t *testing.T) {
	q, e := ParseQuota("", fetchNow)
	if e != nil || q.Known || q.ObservedAt != fetchNow.Unix() {
		t.Fatal("unknown quota is not zero")
	}
	for _, raw := range []string{"upload=1;download=2", "upload=1;download=2;total=0;upload=1", "upload=-1;download=2;total=0", "upload=1;download=2;total=0;arbitrary=1", "upload=18446744073709551615;download=1;total=0", "upload=1;download=2;total=0;expire=9007199254740992"} {
		if _, e := ParseQuota(raw, fetchNow); e == nil {
			t.Fatal("invalid quota")
		}
	}
	config, _ := fetchFixture(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Subscription-Userinfo", fmt.Sprintf("upload=1;download=2;total=0;expire=%d", fetchNow.Unix()-1))
		io.WriteString(w, "synthetic")
	})
	if p, e := Fetch(context.Background(), config, Cache{}, fetchNow); !errors.Is(e, ErrExpired) || len(p.Raw) != 0 {
		t.Fatal("confirmed expiry kept eligible bytes")
	}
}
func TestFetchInputAndCancellationBounds(t *testing.T) {
	config, _ := fetchFixture(t, func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "synthetic") })
	for _, headers := range []map[string]string{{"Host": "untrusted"}, {"X-HWID": "synthetic"}, {"Authorization": "bad\r\nheader"}, {"Authorization": "one", "authorization": "two"}} {
		c := config
		c.Headers = headers
		if _, e := Fetch(context.Background(), c, Cache{}, fetchNow); e == nil {
			t.Fatal("request header boundary")
		}
	}
	if _, e := Fetch(context.Background(), config, Cache{ETag: "bad\r\nvalue"}, fetchNow); e == nil {
		t.Fatal("cache header injection")
	}
	c := config
	c.RedirectOrigins = []string{config.URL + "/not-an-origin"}
	if _, e := Fetch(context.Background(), c, Cache{}, fetchNow); e == nil {
		t.Fatal("redirect grant must be origin")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, e := Fetch(ctx, config, Cache{}, fetchNow); !errors.Is(e, ErrFetch) {
		t.Fatal("cancellation")
	}
	c = config
	c.Network.Fixture = false
	if _, e := Fetch(context.Background(), c, Cache{}, fetchNow); !errors.Is(e, ErrAccess) {
		t.Fatal("ungranted actual address")
	}
	c = config
	c.Network.Roots = nil
	if _, e := Fetch(context.Background(), c, Cache{}, fetchNow); !errors.Is(e, ErrTLS) {
		t.Fatal("TLS authority failure was not classified")
	}
}

func TestFetchPreflightHasNoNetworkSideEffects(t *testing.T) {
	calls := atomic.Int32{}
	config, _ := fetchFixture(t, func(w http.ResponseWriter, r *http.Request) { calls.Add(1); io.WriteString(w, "synthetic") })
	if e := ValidateFetchConfig(config); e != nil || calls.Load() != 0 {
		t.Fatal("validation sent provider traffic")
	}
	config.Headers = map[string]string{"Host": "not-authorized"}
	if e := ValidateFetchConfig(config); e == nil {
		t.Fatal("unsafe header preflight")
	}
	config.Headers = nil
	config.Network.Networks = []netip.Prefix{netip.PrefixFrom(netip.AddrFrom4([4]byte{0, 0, 0, 0}), 0)}
	if e := ValidateFetchConfig(config); e == nil {
		t.Fatal("broad network grant preflight")
	}
}

func TestAddressOnlyReturnsVerifiedRestrictionsWithoutOtherMetadata(t *testing.T) {
	for _, test := range []struct {
		header string
		want   error
	}{
		{fmt.Sprintf("upload=1;download=2;total=10;expire=%d", fetchNow.Unix()), ErrExpired},
		{"upload=100;download=1;total=101", ErrExhausted},
	} {
		config, _ := fetchFixture(t, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Subscription-Userinfo", test.header)
			w.Header().Set("ETag", "ignored")
			w.WriteHeader(http.StatusNoContent)
		})
		for _, limited := range []bool{false, true} {
			config.AddressOnly = limited
			got, err := Fetch(t.Context(), config, Cache{}, fetchNow)
			if !errors.Is(err, test.want) || got.Quota.Known != limited || got.Cache != (Cache{}) || len(got.Raw) != 0 || got.NotModified {
				t.Fatal("restriction scope")
			}
			if limited && !errors.Is(got.Quota.Restriction(fetchNow), test.want) {
				t.Fatal("lost access evidence")
			}
		}
	}
}
