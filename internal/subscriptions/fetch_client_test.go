package subscriptions

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
)

const syntheticClient = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"

func TestSubscriptionClientIdentityIsOptIn(t *testing.T) {
	var calls atomic.Int32
	config, _ := fetchFixture(t, func(w http.ResponseWriter, r *http.Request) {
		step := calls.Add(1)
		ids, agents := r.Header.Values("X-HWID"), r.Header.Values("User-Agent")
		if step == 1 {
			if ids != nil || len(agents) != 1 || agents[0] != "SYN443-Server/1" || r.Header.Values("Accept") != nil {
				t.Error("legacy worker identity changed")
			}
		} else if len(ids) != 1 || ids[0] != syntheticClient || len(agents) != 1 ||
			agents[0] != "SYN443-Subscription/1" || r.Header.Get("Accept") != "*/*" {
			t.Error("expected exactly one virtual identity and the subscription agent")
		}
		w.Header().Set("Subscription-Userinfo", "upload=2; download=3; total=10")
		w.Header().Set("ETag", `"synthetic"`)
		io.WriteString(w, "synthetic-profile")
	})
	for _, step := range []struct{ id, agent string }{
		{"", "SyntheticMobile/1"}, {syntheticClient, ""}, {syntheticClient, "SYN443-Subscription/1"},
	} {
		config.ClientID = step.id
		config.Headers = map[string]string{}
		if step.agent != "" {
			config.Headers["uSeR-aGeNt"] = step.agent
		}
		if err := ValidateFetchConfig(config); err != nil {
			t.Fatal("valid client rejected")
		}
		got, err := Fetch(t.Context(), config, Cache{}, fetchNow)
		if err != nil || got.Quota.Used != 5 || got.Quota.Limit != 10 || got.Cache.ETag != `"synthetic"` ||
			string(got.Raw) != "synthetic-profile" || config.Headers["uSeR-aGeNt"] != step.agent {
			t.Fatal("fetch changed caller settings or lost response metadata")
		}
	}
	encoded, err := json.Marshal(config)
	if calls.Load() != 3 || err != nil || strings.Contains(string(encoded), syntheticClient) ||
		strings.Contains(fmt.Sprintf("%v %+v %#v", config, config, config), syntheticClient) {
		t.Fatal("validation performed I/O or client identity escaped redaction")
	}
	for _, variant := range []string{"8", "9", "a", "b"} {
		config.ClientID = syntheticClient[:19] + variant + syntheticClient[20:]
		if ValidateFetchConfig(config) != nil {
			t.Fatal("rejected canonical UUIDv4 variant")
		}
	}
}

func TestAddressOnlyUsesSubscriptionAgentAndRejectsRedirects(t *testing.T) {
	var peerCalls atomic.Int32
	peer, server := fetchFixture(t, func(w http.ResponseWriter, _ *http.Request) {
		peerCalls.Add(1)
		w.WriteHeader(http.StatusNoContent)
	})
	for _, tc := range []struct {
		addressOnly bool
		client      string
		redirect    int
		crossOrigin bool
	}{
		{false, "", 0, false},
		{true, "", 0, false},
		{true, syntheticClient, 0, false},
		{true, "", 301, false},
		{true, syntheticClient, 302, false},
		{true, "", 303, false},
		{true, syntheticClient, 307, false},
		{true, "", 308, false},
		{true, syntheticClient, 307, true},
	} {
		var calls atomic.Int32
		config, _ := fetchFixture(t, func(w http.ResponseWriter, r *http.Request) {
			if calls.Add(1) != 1 {
				t.Error("followed a same-origin redirect")
				w.WriteHeader(http.StatusNoContent)
				return
			}
			agent := "SYN443-Server/1"
			if tc.addressOnly {
				agent = "SYN443-Subscription/1"
			}
			if agents := r.Header.Values("User-Agent"); len(agents) != 1 || agents[0] != agent {
				t.Error("unexpected subscription agent")
			}
			ids := r.Header.Values("X-HWID")
			if tc.client == "" && ids != nil || tc.client != "" && (len(ids) != 1 || ids[0] != tc.client) {
				t.Error("unexpected virtual identity")
			}
			if tc.redirect != 0 {
				location := "/unexpected"
				if tc.crossOrigin {
					location = peer.URL
				}
				w.Header().Set("Location", location)
				w.Header().Set("ETag", `"redirect"`)
				w.WriteHeader(tc.redirect)
			}
			io.WriteString(w, "synthetic-profile")
		})
		config.AddressOnly, config.ClientID = tc.addressOnly, tc.client
		// Even an otherwise trusted, explicitly allowed origin cannot receive
		// a second request from an address-only fetch.
		config.Network.Roots.AddCert(server.Certificate())
		config.RedirectOrigins = []string{peer.URL}
		got, err := Fetch(t.Context(), config, Cache{}, fetchNow)
		if calls.Load() != 1 || peerCalls.Load() != 0 {
			t.Fatal("address projection changed the request count", tc.redirect)
		}
		if tc.redirect == 0 {
			if err != nil || string(got.Raw) != "synthetic-profile" {
				t.Fatal("ordinary response failed")
			}
		} else if !errors.Is(err, ErrAccess) || got.Raw != nil || got.NotModified || got.Cache != (Cache{}) {
			t.Fatal("redirect supplied an address response", tc.redirect)
		}
	}
}

func TestSubscriptionClientRejectsInvalidIdentityBeforeNetwork(t *testing.T) {
	var calls atomic.Int32
	config, _ := fetchFixture(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusNoContent)
	})
	reject := func(id string, headers map[string]string, want error) {
		t.Helper()
		config.ClientID, config.Headers = id, headers
		got, err := Fetch(t.Context(), config, Cache{}, fetchNow)
		if !errors.Is(err, want) || !errors.Is(ValidateFetchConfig(config), want) ||
			calls.Load() != 0 || got.Raw != nil || got.NotModified {
			t.Fatal("invalid virtual client must be refused before a request")
		}
	}
	for _, id := range []string{
		" ", syntheticClient[1:], syntheticClient + "a", syntheticClient + "\n", strings.ToUpper(syntheticClient),
		strings.ReplaceAll(syntheticClient, "-", ""), "{" + syntheticClient + "}", "urn:uuid:" + syntheticClient,
		strings.Replace(syntheticClient, "-4", "-5", 1), strings.Replace(syntheticClient, "-8", "-7", 1),
		strings.Replace(syntheticClient, "-8", "-c", 1), "g" + syntheticClient[1:],
	} {
		reject(id, nil, ErrInvalid)
	}
	for _, agent := range []string{"", "SYN443-Server/1", "syn443-subscription/1", "SYN443-Subscription/1 ", "SyntheticMobile/1"} {
		reject(syntheticClient, map[string]string{"USER-agent": agent}, ErrInvalid)
	}
	reject(syntheticClient, map[string]string{"user-agent": subscriptionAgent, "User-Agent": subscriptionAgent}, ErrInvalid)
	for _, name := range []string{"X-HWID", "x-hWiD", "HWID", "X-Device-ID", "X-Platform"} {
		reject(syntheticClient, map[string]string{name: syntheticClient}, ErrUnsupported)
	}
}

func TestSubscriptionClientDropsIdentityAcrossOrigins(t *testing.T) {
	var calls atomic.Int32
	check := func(r *http.Request, step int32) {
		t.Helper()
		if calls.Add(1) != step || r.UserAgent() != "SYN443-Subscription/1" || r.Referer() != "" {
			t.Error("unexpected request order, agent or referrer")
		}
		if step <= 2 {
			if r.Header.Get("X-HWID") != syntheticClient || r.Header.Get("Accept") != "application/json" ||
				r.Header.Get("Authorization") != "Bearer synthetic" || r.Header.Get("X-API-Key") != "synthetic" {
				t.Error("original origin did not receive configured headers")
			}
		} else if r.Header.Values("X-HWID") != nil || r.Header.Values("Authorization") != nil ||
			r.Header.Values("X-API-Key") != nil || r.Header.Get("Accept") != "*/*" {
			t.Error("a redirect retained or restored credentials or a custom accept value")
		}
		if (r.Header.Get("If-None-Match") != "") != (step == 1) || (r.Header.Get("If-Modified-Since") != "") != (step == 1) {
			t.Error("validators must stay bound to the initial URL")
		}
	}
	var back atomic.Value
	peer, server := fetchFixture(t, func(w http.ResponseWriter, r *http.Request) {
		check(r, 3)
		w.Header().Set("Location", back.Load().(string))
		w.WriteHeader(http.StatusPermanentRedirect)
	})
	config, _ := fetchFixture(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			check(r, 1)
			w.Header().Set("Location", "/same")
			w.WriteHeader(http.StatusMovedPermanently)
		case "/same":
			check(r, 2)
			w.Header().Set("Location", peer.URL)
			w.WriteHeader(http.StatusSeeOther)
		case "/return":
			check(r, 4)
			w.Header().Set("ETag", `"redirect"`)
			io.WriteString(w, "synthetic-profile")
		default:
			t.Error("unexpected request path")
			w.WriteHeader(http.StatusNotFound)
		}
	})
	back.Store(config.URL + "/return")
	config.ClientID = syntheticClient
	config.Network.Roots.AddCert(server.Certificate())
	config.RedirectOrigins = []string{peer.URL}
	config.Headers = map[string]string{"Accept": "application/json", "Authorization": "Bearer synthetic", "X-API-Key": "synthetic"}
	got, err := Fetch(t.Context(), config, Cache{ETag: `"cached"`, LastModified: fetchNow.Format(http.TimeFormat)}, fetchNow)
	if err != nil || calls.Load() != 4 || string(got.Raw) != "synthetic-profile" || got.Cache != (Cache{}) ||
		len(config.Headers) != 3 || config.Headers["Accept"] != "application/json" {
		t.Fatal("cross-origin fetch did not finish cleanly")
	}
}

func TestSubscriptionClientPreservesAccessAndQuotaGuards(t *testing.T) {
	var peerCalls atomic.Int32
	peer, server := fetchFixture(t, func(w http.ResponseWriter, r *http.Request) {
		peerCalls.Add(1)
		io.WriteString(w, "unexpected")
	})
	var sourceCalls atomic.Int32
	config, _ := fetchFixture(t, func(w http.ResponseWriter, r *http.Request) {
		sourceCalls.Add(1)
		switch r.URL.Path {
		case "/denied":
			w.WriteHeader(http.StatusForbidden)
		case "/revoked":
			w.WriteHeader(http.StatusGone)
		case "/expired":
			w.Header().Set("Subscription-Userinfo", "upload=0; download=0; total=10; expire=1")
		case "/spent":
			w.Header().Set("Subscription-Userinfo", "upload=3; download=7; total=10")
		default:
			target := peer.URL
			if r.URL.Path == "/reflected" {
				target += "/?client=" + strings.ReplaceAll(r.Header.Get("X-HWID"), "-", "%2D")
			}
			w.Header().Set("Location", target)
			w.WriteHeader(http.StatusTemporaryRedirect)
		}
		io.WriteString(w, "rejected")
	})
	config.ClientID = syntheticClient
	config.Network.Roots.AddCert(server.Certificate())
	reject := func(c FetchConfig, path string, want error) {
		t.Helper()
		c.URL += path
		got, err := Fetch(t.Context(), c, Cache{}, fetchNow)
		if !errors.Is(err, want) || got.Raw != nil || got.NotModified || got.Cache != (Cache{}) || peerCalls.Load() != 0 {
			t.Fatal("client identity weakened the fetch boundary")
		}
	}
	blocked := config
	blocked.Network.Fixture = false
	reject(blocked, "/", ErrAccess)
	if sourceCalls.Load() != 0 {
		t.Fatal("untrusted network reached the source")
	}
	reject(config, "/", ErrAccess)
	config.RedirectOrigins = []string{peer.URL}
	reject(config, "/reflected", ErrAccess)
	reject(config, "/denied", ErrAccess)
	reject(config, "/revoked", ErrRevoked)
	reject(config, "/expired", ErrExpired)
	reject(config, "/spent", ErrExhausted)
}
