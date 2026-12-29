package netbirdapi

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const token = "synthetic-netbird-management-token"

var now = time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)

func tag() string { return base64.RawURLEncoding.EncodeToString(make([]byte, 32)) }
func keyExample() keyWire {
	raw := make([]byte, 16)
	if _, e := rand.Read(raw); e != nil {
		panic("fixture entropy")
	}
	name, _ := operationName(tag())
	return keyWire{ID: "key-a", Name: name, Key: fmt.Sprintf("%x-%x-%x-%x-%x", raw[:4], raw[4:6], raw[6:8], raw[8:10], raw[10:]), Type: "one-off", Expires: now.Add(24 * time.Hour), Valid: true, Groups: []string{"group-a"}, UsageLimit: 1}
}
func writeJSON(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(value)
}
func fixture(t *testing.T, handler http.HandlerFunc) (*Client, *httptest.Server, *atomic.Int32) {
	t.Helper()
	calls := &atomic.Int32{}
	example := keyExample()
	var removed atomic.Bool
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Header.Get("Authorization") != "Token "+token || r.Header.Get("Origin") != "" || r.Header.Get("Cookie") != "" {
			t.Error("management credential boundary")
			w.WriteHeader(403)
			return
		}
		if handler != nil {
			handler(w, r)
			return
		}
		switch r.Method + " " + r.URL.Path {
		case "GET /api/accounts":
			writeJSON(w, []map[string]string{{"id": "account-a"}})
		case "GET /api/setup-keys":
			writeJSON(w, []keyWire{example})
		case "GET /api/setup-keys/key-a":
			if removed.Load() {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			writeJSON(w, example)
		case "POST /api/setup-keys":
			var request map[string]any
			if json.NewDecoder(r.Body).Decode(&request) != nil || len(request) != 7 || request["name"] != example.Name || request["type"] != "one-off" || request["expires_in"] != float64(86400) || request["usage_limit"] != float64(1) || request["ephemeral"] != false || request["allow_extra_dns_labels"] != false {
				t.Error("unsafe setup key parameters")
				w.WriteHeader(400)
				return
			}
			writeJSON(w, example)
		case "DELETE /api/setup-keys/key-a":
			removed.Store(true)
			w.WriteHeader(204)
		default:
			t.Error("unexpected management path")
			w.WriteHeader(404)
		}
	}))
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	s.StartTLS()
	t.Cleanup(s.Close)
	roots := x509.NewCertPool()
	roots.AddCert(s.Certificate())
	c, e := New(Config{ResourceID: "mesh-a", APIOrigin: s.URL, AccountID: "account-a", Token: token, Roots: roots, AllowedNetworks: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}, FixtureLoopback: true})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(c.Close)
	return c, s, calls
}
func wantError(t *testing.T, e error, unknown bool) *Error {
	t.Helper()
	var v *Error
	if !errors.As(e, &v) || v.OutcomeUnknown != unknown {
		t.Fatal("incorrect mutation outcome", e, unknown)
	}
	if strings.Contains(e.Error(), token) || strings.Contains(e.Error(), "https://") {
		t.Fatal("error leaked management data")
	}
	return v
}
func fixtureDispatch(ctx context.Context) (time.Time, error) { return now, ctx.Err() }

func TestCreateOneOffRequiresDispatchAfterAccountCheck(t *testing.T) {
	for _, scenario := range []string{"wrong-account", "rejected", "zero-time", "cancelled", "allowed"} {
		t.Run(scenario, func(t *testing.T) {
			var accounts, dispatches, posts atomic.Int32
			c, _, _ := fixture(t, func(w http.ResponseWriter, r *http.Request) {
				switch r.Method + " " + r.URL.Path {
				case "GET /api/accounts":
					if accounts.Add(1) != 1 || dispatches.Load() != 0 {
						t.Error("account must precede dispatch")
					}
					account := "account-a"
					if scenario == "wrong-account" {
						account = "account-b"
					}
					writeJSON(w, []map[string]string{{"id": account}})
				case "POST /api/setup-keys":
					if posts.Add(1) != 1 || dispatches.Load() != 1 || scenario != "allowed" {
						t.Error("creation crossed the dispatch boundary")
					}
					writeJSON(w, keyExample())
				default:
					t.Error("unexpected provider operation")
					w.WriteHeader(http.StatusBadRequest)
				}
			})
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			key, err := c.CreateOneOff(ctx, tag(), []string{"group-a"}, func(callCtx context.Context) (time.Time, error) {
				deadline, ok := callCtx.Deadline()
				if dispatches.Add(1) != 1 || accounts.Load() != 1 || posts.Load() != 0 ||
					!ok || time.Until(deadline) > 12*time.Second || callCtx.Err() != nil {
					t.Fatal("expected one bounded dispatch after account verification")
				}
				switch scenario {
				case "rejected":
					return now, errors.New(token)
				case "zero-time":
					return time.Time{}, nil
				case "cancelled":
					cancel()
				}
				return now, nil
			})
			wantDispatches := int32(1)
			if scenario == "wrong-account" {
				wantDispatches = 0
			}
			if accounts.Load() != 1 || dispatches.Load() != wantDispatches {
				t.Fatal("unexpected account or dispatch count")
			}
			if scenario == "allowed" {
				if err != nil || posts.Load() != 1 || key.Secret == "" {
					t.Fatal("authorized setup key was not created once")
				}
				return
			}
			wantError(t, err, false)
			if posts.Load() != 0 || key.Secret != "" {
				t.Fatal("rejected dispatch created a setup key")
			}
		})
	}
}

func TestOneOffAccountBoundSetupCreationMetadataAndOwnershipCheckedRevocation(t *testing.T) {
	c, _, calls := fixture(t, nil)
	created, e := c.CreateOneOff(context.Background(), tag(), []string{"group-a"}, fixtureDispatch)
	if e != nil || created.ID != "key-a" || !setupValue.MatchString(created.Secret) || !created.Expires.Equal(now.Add(24*time.Hour)) || calls.Load() != 2 {
		t.Fatal("one-off creation", e)
	}
	data, _ := json.Marshal(created)
	config, _ := json.Marshal(c.config)
	if strings.Contains(string(data), created.Secret) || strings.Contains(fmt.Sprintf("%v %#v %v %#v %v %#v", created, created, c, c, c.config, c.config), created.Secret) || string(config) != "{}" {
		t.Fatal("secret diagnostics/serialization")
	}
	found, e := c.FindOperation(context.Background(), tag())
	if e != nil || len(found) != 1 || found[0].ID != created.ID || found[0].Secret != "" {
		t.Fatal("metadata exposed setup value", e)
	}
	if e = c.RevokeOwned(context.Background(), tag(), created.ID); e != nil {
		t.Fatal("owned revoke", e)
	}
	c.Close()
	wantError(t, func() error { _, e := c.FindOperation(context.Background(), tag()); return e }(), false)
}
func TestAccountAndKeyOwnershipAreRecheckedBeforeEveryMutation(t *testing.T) {
	for _, scenario := range []string{"account", "other-account", "name", "id", "missing", "revoked-delete"} {
		t.Run(scenario, func(t *testing.T) {
			var writes atomic.Int32
			c, _, _ := fixture(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method == "DELETE" || r.Method == "POST" {
					writes.Add(1)
					w.WriteHeader(404)
					return
				}
				if r.URL.Path == "/api/accounts" {
					if scenario == "account" {
						writeJSON(w, []map[string]string{{"id": "foreign"}})
					} else if scenario == "other-account" {
						writeJSON(w, []map[string]string{{"id": "account-a"}, {"id": "foreign"}})
					} else {
						writeJSON(w, []map[string]string{{"id": "account-a"}})
					}
					return
				}
				key := keyExample()
				if scenario == "name" {
					key.Name = "unrelated"
				}
				if scenario == "id" {
					key.ID = "other-key"
				}
				if scenario == "missing" || scenario == "revoked-delete" && writes.Load() > 0 {
					w.WriteHeader(404)
					return
				}
				writeJSON(w, key)
			})
			e := c.RevokeOwned(context.Background(), tag(), "key-a")
			if scenario == "missing" || scenario == "revoked-delete" {
				if e != nil {
					t.Fatal(e)
				}
			} else {
				wantError(t, e, false)
			}
			want := int32(0)
			if scenario == "revoked-delete" {
				want = 1
			}
			if writes.Load() != want {
				t.Fatal("foreign key mutated")
			}
		})
	}
}
func TestCreateFailureIsNotRetriedAndRemainsUnknownAfterDispatch(t *testing.T) {
	for _, scenario := range []string{"lost-reply", "malformed", "duplicate", "wrong-groups", "used", "expiry", "masked", "redirect", "denied", "rate", "server", "oversize", "compressed", "missing-count", "null-count"} {
		t.Run(scenario, func(t *testing.T) {
			var creates atomic.Int32
			c, _, _ := fixture(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/api/accounts" {
					writeJSON(w, []map[string]string{{"id": "account-a"}})
					return
				}
				if r.Method != "POST" {
					t.Error("mutation reconciliation must be explicit")
					w.WriteHeader(400)
					return
				}
				creates.Add(1)
				key := keyExample()
				switch scenario {
				case "lost-reply":
					conn, _, e := w.(http.Hijacker).Hijack()
					if e != nil {
						t.Error(e)
						return
					}
					conn.Close()
					return
				case "malformed":
					w.Header().Set("Content-Type", "application/json")
					io.WriteString(w, "{")
					return
				case "duplicate":
					w.Header().Set("Content-Type", "application/json")
					io.WriteString(w, `{"id":"a","id":"b"}`)
					return
				case "wrong-groups":
					key.Groups = []string{"foreign"}
				case "used":
					key.UsedTimes = 1
				case "expiry":
					key.Expires = now.Add(48 * time.Hour)
				case "masked":
					key.Key = "masked"
				case "redirect":
					w.Header().Set("Location", "https://foreign.example.invalid")
					w.WriteHeader(302)
					return
				case "denied":
					w.WriteHeader(403)
					return
				case "rate":
					w.WriteHeader(429)
					return
				case "server":
					w.WriteHeader(503)
					return
				case "oversize":
					w.Header().Set("Content-Type", "application/json")
					io.WriteString(w, strings.Repeat("x", maxBody+1))
					return
				case "compressed":
					w.Header().Set("Content-Encoding", "gzip")
				case "missing-count", "null-count":
					raw, _ := json.Marshal(key)
					var obj map[string]any
					json.Unmarshal(raw, &obj)
					if scenario == "missing-count" {
						delete(obj, "used_times")
					} else {
						obj["used_times"] = nil
					}
					writeJSON(w, obj)
					return
				}
				writeJSON(w, key)
			})
			value, e := c.CreateOneOff(context.Background(), tag(), []string{"group-a"}, fixtureDispatch)
			wantError(t, e, true)
			if value.Secret != "" || creates.Load() != 1 {
				t.Fatal("uncertain creation retried or leaked key")
			}
		})
	}
}
func TestInvalidConfigOperationsTLSAndCancellationCannotSendSetupRequest(t *testing.T) {
	c, s, calls := fixture(t, nil)
	for _, change := range []func(*Config){
		func(c *Config) { c.ResourceID = "../escape" }, func(c *Config) { c.AccountID = "" }, func(c *Config) { c.Token = "short" }, func(c *Config) { c.Token = token + "\n" },
		func(c *Config) { c.APIOrigin = "http://example.invalid" }, func(c *Config) {
			u := url.URL{Scheme: "https", Host: "example.invalid", User: url.UserPassword("synthetic-user", "synthetic-password")}
			c.APIOrigin = u.String()
		}, func(c *Config) { c.APIOrigin = "https://example.invalid/path" }, func(c *Config) { c.APIOrigin = "https://example.invalid/?query" }, func(c *Config) { c.APIOrigin = "https://example.invalid/#fragment" }, func(c *Config) { c.APIOrigin = "https://example.invalid:0" },
	} {
		copy := c.config
		change(&copy)
		if invalid, e := New(copy); e == nil {
			invalid.Close()
			t.Fatal("unsafe config accepted")
		}
	}
	for _, groups := range [][]string{nil, {"group-a", "group-a"}, {"../group"}, make([]string, 17)} {
		_, e := c.CreateOneOff(context.Background(), tag(), groups, fixtureDispatch)
		wantError(t, e, false)
	}
	_, e := c.CreateOneOff(context.Background(), "invalid", []string{"group-a"}, fixtureDispatch)
	wantError(t, e, false)
	_, e = c.CreateOneOff(context.Background(), tag(), []string{"group-a"}, nil)
	wantError(t, e, false)
	_, e = c.FindOperation(nil, tag())
	wantError(t, e, false)
	_, e = c.FindOperation(context.Background(), "invalid")
	wantError(t, e, false)
	wantError(t, c.RevokeOwned(context.Background(), tag(), "../foreign"), false)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, e = c.FindOperation(ctx, tag())
	wantError(t, e, false)
	if calls.Load() != 0 {
		t.Fatal("invalid operation reached provider")
	}
	for _, kind := range []string{"wrong-root", "production-loopback"} {
		copy := c.config
		if kind == "wrong-root" {
			copy.Roots = x509.NewCertPool()
		} else {
			copy.FixtureLoopback = false
		}
		other, e := New(copy)
		if e != nil {
			t.Fatal(e)
		}
		_, e = other.CreateOneOff(context.Background(), tag(), []string{"group-a"}, fixtureDispatch)
		other.Close()
		wantError(t, e, false)
		if calls.Load() != 0 {
			t.Fatal("TLS/address boundary bypassed")
		}
	}
	if !strings.HasPrefix(s.URL, "https://") {
		t.Fatal("fixture transport")
	}
}
func TestMetadataRejectsNullDuplicateAndUnsafeRemoteIDsWithoutTreatingThemAsUnused(t *testing.T) {
	for _, raw := range []string{`null`, `{"id":null}`, `{"id":true}`, `{"id":1.5}`, `{"id":-1}`, `{"id":"../x"}`} {
		var key keyWire
		if json.Unmarshal([]byte(raw), &key) == nil {
			t.Fatal("invalid key metadata accepted")
		}
	}
	for _, raw := range []string{`42`, `"key-a"`} {
		var id remoteID
		if json.Unmarshal([]byte(raw), &id) != nil {
			t.Fatal("documented external ID encoding")
		}
	}
	var key keyWire
	encoded, _ := json.Marshal(keyExample())
	if json.Unmarshal(encoded, &key) != nil {
		t.Fatal("key fixture")
	}
	key.UsedTimes = -1
	if _, e := metadata(key); e == nil {
		t.Fatal("negative use count")
	}
}

func TestCloseCancelsBoundedReadersAndMutationBodyCancellationRemainsUnknown(t *testing.T) {
	entered := make(chan struct{}, 2)
	c, _, _ := fixture(t, func(w http.ResponseWriter, r *http.Request) { entered <- struct{}{}; <-r.Context().Done() })
	finished := make(chan error, 2)
	for i := 0; i < 2; i++ {
		go func() { _, e := c.FindOperation(context.Background(), tag()); finished <- e }()
	}
	for i := 0; i < 2; i++ {
		select {
		case <-entered:
		case <-time.After(2 * time.Second):
			t.Fatal("reader did not enter")
		}
	}
	_, e := c.FindOperation(context.Background(), tag())
	if wantError(t, e, false).Code != "busy" {
		t.Fatal("unbounded parallel requests")
	}
	c.Close()
	for i := 0; i < 2; i++ {
		select {
		case e := <-finished:
			if wantError(t, e, false).Code != "cancelled" {
				t.Fatal("Close lost cancellation")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("Close did not cancel reads")
		}
	}
	posted := make(chan struct{})
	mutating, _, _ := fixture(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/accounts" {
			writeJSON(w, []map[string]string{{"id": "account-a"}})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(201)
		w.(http.Flusher).Flush()
		close(posted)
		<-r.Context().Done()
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := make(chan error, 1)
	go func() { _, e := mutating.CreateOneOff(ctx, tag(), []string{"group-a"}, fixtureDispatch); result <- e }()
	select {
	case <-posted:
	case <-time.After(2 * time.Second):
		t.Fatal("mutation did not enter")
	}
	cancel()
	select {
	case e := <-result:
		if wantError(t, e, true).Code != "cancelled" {
			t.Fatal("mutation cancellation was treated as a safe retry")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("body read ignored cancellation")
	}
}

func TestDisablePreservesUsageCounterAndInspectsIdentityWithoutReturningASecret(t *testing.T) {
	key := keyExample()
	var mu sync.Mutex
	var puts atomic.Int32
	c, _, _ := fixture(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.URL.Path == "/api/accounts" {
			writeJSON(w, []map[string]string{{"id": "account-a"}})
			return
		}
		if r.Method == "GET" {
			writeJSON(w, key)
			return
		}
		if r.Method != "PUT" {
			t.Error("revocation must preserve provider record")
			w.WriteHeader(400)
			return
		}
		puts.Add(1)
		var body struct {
			Revoked bool     `json:"revoked"`
			Groups  []string `json:"auto_groups"`
		}
		if json.NewDecoder(r.Body).Decode(&body) != nil || !body.Revoked || len(body.Groups) != 1 || body.Groups[0] != "group-a" {
			t.Error("unsafe revocation")
			w.WriteHeader(400)
			return
		}
		// Registration may win between the initial read and revocation. Preserve
		// that evidence instead of interpreting deletion as zero registrations.
		key.Revoked = true
		key.Valid = false
		key.UsedTimes = 1
		writeJSON(w, key)
	})
	for i := 0; i < 2; i++ {
		meta, e := c.DisableOwned(context.Background(), tag(), "key-a")
		if e != nil || !meta.Revoked || meta.UsedTimes != 1 || meta.Secret != "" || meta.Type != "one-off" || meta.UsageLimit != 1 {
			t.Fatal("usage evidence lost", e)
		}
	}
	meta, e := c.InspectOwned(context.Background(), tag(), "key-a")
	if e != nil || !meta.Revoked || meta.UsedTimes != 1 || meta.Secret != "" || puts.Load() != 1 {
		t.Fatal("idempotent readback/secret boundary", e)
	}
}

func TestInspectOwnedRefusalKeepsAuthorityErrorsDistinctFromTransientFailures(t *testing.T) {
	for _, stage := range []string{"account", "key"} {
		for _, tc := range []struct {
			status int
			code   string
		}{
			{http.StatusUnauthorized, "access_denied"},
			{http.StatusForbidden, "access_denied"},
			{http.StatusTooManyRequests, "rate_limited"},
			{http.StatusServiceUnavailable, "provider_unavailable"},
		} {
			t.Run(fmt.Sprintf("%s/%d", stage, tc.status), func(t *testing.T) {
				paths := []string{"/api/accounts"}
				if stage == "key" {
					paths = append(paths, "/api/setup-keys/key-a")
				}
				var step atomic.Int32
				c, _, calls := fixture(t, func(w http.ResponseWriter, r *http.Request) {
					i := int(step.Add(1)) - 1
					if r.Method != http.MethodGet || i >= len(paths) || r.RequestURI != paths[i] {
						t.Error("unexpected inspection request")
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					if i == len(paths)-1 {
						w.Header().Set("Content-Type", "application/json")
						w.WriteHeader(tc.status)
					}
					if r.URL.Path == "/api/accounts" {
						writeJSON(w, []map[string]string{{"id": "account-a"}})
					} else {
						writeJSON(w, keyExample())
					}
				})
				key, err := c.InspectOwned(context.Background(), tag(), "key-a")
				if got := wantError(t, err, false).Code; got != tc.code {
					t.Fatalf("inspection error = %s, want %s", got, tc.code)
				}
				if !reflect.DeepEqual(key, SetupKey{}) || int(calls.Load()) != len(paths) {
					t.Fatal("failed inspection returned key material or changed request count")
				}
			})
		}
	}
}

func TestDisableUnknownOrMismatchingResponseCannotProveUnusedRegistration(t *testing.T) {
	for _, scenario := range []string{"lost-reply", "not-revoked", "count-decrease", "changed-id", "changed-name", "changed-groups", "changed-expiry", "foreign-before"} {
		t.Run(scenario, func(t *testing.T) {
			var puts atomic.Int32
			c, _, _ := fixture(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/api/accounts" {
					writeJSON(w, []map[string]string{{"id": "account-a"}})
					return
				}
				key := keyExample()
				key.UsedTimes = 1
				if r.Method == "GET" {
					if scenario == "foreign-before" {
						key.Name = "foreign"
					}
					writeJSON(w, key)
					return
				}
				puts.Add(1)
				key.Revoked = true
				key.Valid = false
				switch scenario {
				case "lost-reply":
					conn, _, e := w.(http.Hijacker).Hijack()
					if e != nil {
						t.Error(e)
						return
					}
					conn.Close()
					return
				case "not-revoked":
					key.Revoked = false
				case "count-decrease":
					key.UsedTimes = 0
				case "changed-id":
					key.ID = "foreign-key"
				case "changed-name":
					key.Name = "foreign"
				case "changed-groups":
					key.Groups = []string{"foreign"}
				case "changed-expiry":
					key.Expires = key.Expires.Add(time.Hour)
				}
				writeJSON(w, key)
			})
			m, e := c.DisableOwned(context.Background(), tag(), "key-a")
			wantError(t, e, scenario != "foreign-before")
			want := int32(1)
			if scenario == "foreign-before" {
				want = 0
			}
			if m.ID != "" || m.Secret != "" || puts.Load() != want {
				t.Fatal("uncertain revocation accepted or retried")
			}
		})
	}
	c, _, calls := fixture(t, nil)
	_, e := c.DisableOwned(context.Background(), tag(), "../foreign")
	wantError(t, e, false)
	_, e = c.InspectOwned(context.Background(), "invalid", "key-a")
	wantError(t, e, false)
	if calls.Load() != 0 {
		t.Fatal("invalid revocation reached provider")
	}
}

func TestDisableOwnedChecksRedactedObservationBeforeMutation(t *testing.T) {
	for _, scenario := range []string{"success", "rejected", "lost-reply", "foreign"} {
		t.Run(scenario, func(t *testing.T) {
			var observations, puts atomic.Int32
			key := keyExample()
			key.UsedTimes, key.Valid = 1, false
			if scenario == "foreign" {
				key.Name = "other-operation"
			}
			c, _, _ := fixture(t, func(w http.ResponseWriter, r *http.Request) {
				switch r.Method + " " + r.URL.Path {
				case "GET /api/accounts":
					writeJSON(w, []map[string]string{{"id": "account-a"}})
				case "GET /api/setup-keys/key-a":
					writeJSON(w, key)
				case "PUT /api/setup-keys/key-a":
					puts.Add(1)
					var body struct {
						Groups []string `json:"auto_groups"`
					}
					if observations.Load() != 1 || json.NewDecoder(r.Body).Decode(&body) != nil || len(body.Groups) != 1 || body.Groups[0] != "group-a" {
						t.Error("PUT preceded the observation or changed group authority")
					}
					if scenario == "lost-reply" {
						w.WriteHeader(http.StatusServiceUnavailable)
						return
					}
					response := key
					response.Revoked = true
					writeJSON(w, response)
				default:
					t.Error("unexpected provider operation")
					w.WriteHeader(http.StatusNotFound)
				}
			})
			k, err := c.DisableOwnedWithObservation(t.Context(), tag(), "key-a", func(before SetupKey) error {
				observations.Add(1)
				if before.ID != "key-a" || before.Name != key.Name || before.Secret != "" || before.UsedTimes != 1 || len(before.Groups) != 1 {
					t.Fatal("unverified or unredacted observation")
				}
				before.Groups[0] = "foreign"
				if scenario == "rejected" {
					return errors.New("local observation rejected")
				}
				return nil
			})
			wantObservations, wantPuts := int32(1), int32(1)
			if scenario == "foreign" {
				wantObservations = 0
			}
			if scenario == "rejected" || scenario == "foreign" {
				wantPuts = 0
			}
			if observations.Load() != wantObservations || puts.Load() != wantPuts || k.Secret != "" {
				t.Fatal("unexpected observation or mutation count")
			}
			if scenario == "success" {
				if err != nil || !k.Revoked || k.UsedTimes != 1 {
					t.Fatal("disable failed", err)
				}
			} else {
				wantError(t, err, scenario == "lost-reply")
				if k.ID != "" {
					t.Fatal("failed disable returned a receipt")
				}
			}
		})
	}
}
