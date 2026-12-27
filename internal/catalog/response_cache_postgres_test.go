//go:build postgres

package catalog

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/subscriptions"
)

func TestSQLServerResponseCacheSharedByReaders(t *testing.T) {
	api, store, actor, now := databaseFixture(t)
	ctx := t.Context()
	const body = "http://cache.example.invalid:443#Synthetic"
	const modified = "Wed, 21 Oct 2015 07:28:00 GMT"
	var requests atomic.Int32
	provider := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		etag, since := r.Header.Get("If-None-Match"), r.Header.Get("If-Modified-Since")
		switch requests.Add(1) {
		case 1:
			if etag != "" || since != "" {
				t.Error("initial request supplied a validator")
			}
			w.Header().Set("ETag", `"synthetic-original"`)
			w.Header().Set("Last-Modified", modified)
			w.Header().Set("Subscription-Userinfo", "upload=0;download=1;total=10")
		case 2:
			if etag != `"synthetic-original"` || since != modified {
				t.Error("revalidation lost its original validators")
			}
			w.Header().Set("ETag", `"synthetic-next"`)
			w.Header().Set("Subscription-Userinfo", "upload=0;download=2;total=10")
			w.WriteHeader(http.StatusNotModified)
			return
		case 3:
			if etag != `"synthetic-next"` || since != modified {
				t.Error("replacement validators were not bound to the new observation")
			}
			// A full 200 without validators retires both previous values.
		case 4:
			if etag != "" || since != "" {
				t.Error("reused a validator after a validator-free response")
			}
			w.WriteHeader(http.StatusNotModified)
			return
		default:
			t.Error("readers caused an extra provider request")
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(provider.Close)
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: provider.Certificate().Raw})
	credential, err := json.Marshal(FetchCredential{URL: provider.URL, RootCA: string(ca), AllowedNetworks: []string{"127.0.0.1/32"}})
	if err != nil {
		t.Fatal(err)
	}
	source := sourceExample(now)
	source.Mode = "server"
	source, err = api.PutSource(ctx, actor, source, SecretPatch{Operation: "replace", Value: credential}, "create", now)
	if err != nil {
		t.Fatal(err)
	}
	worker := Worker{Store: store, FixtureLoopback: true, Clock: func() time.Time { return now }}
	refresh := func(key, reason string) SnapshotView {
		t.Helper()
		queued, err := api.Queue(ctx, actor, source.ID, source.Revision, key, nil, now)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = api.Queue(ctx, actor, source.ID, source.Revision, key+"-duplicate", nil, now); !errors.Is(err, ErrConflict) {
			t.Fatal("parallel request could schedule a second fetch", err)
		}
		job, err := worker.ProcessOne(ctx)
		if err != nil || job.ID != queued.ID || job.Reason != reason ||
			reason == "" && job.Phase != "succeeded" || reason != "" && job.Phase != "failed" {
			t.Fatal("unexpected response outcome", job.Phase, job.Reason, err)
		}
		view, err := api.GetSnapshot(ctx, actor, source.ID, "", now)
		if err != nil || len(view.Profiles) != 1 {
			t.Fatal("missing active snapshot", err)
		}
		return view
	}
	first := refresh("first", "")
	var validators, profiles []byte
	err = fixtureWorker.QueryRowContext(ctx, `SELECT s.fetch_cache,a.profiles FROM catalog_sources s
 JOIN catalog_snapshots a ON a.source_id=s.id AND a.id=s.active_snapshot WHERE s.id=$1`, source.ID).Scan(&validators, &profiles)
	if err != nil || len(validators) == 0 || len(profiles) == 0 || bytes.Contains(validators, []byte("synthetic-original")) ||
		bytes.Contains(profiles, []byte("cache.example.invalid")) {
		t.Fatal("working copy must be encrypted", err)
	}
	raw, err := store.open(validators, aad("active-fetch-cache", source.ID+"/"+first.Snapshot.ID, source.Revision))
	if err != nil || bytes.Contains(raw, []byte("cache.example.invalid")) {
		t.Fatal("provider data escaped into the validator record", err)
	}
	clear(raw)
	inventory, err := json.Marshal(first)
	if err != nil || bytes.Contains(inventory, []byte("cache.example.invalid")) || bytes.Contains(inventory, []byte("synthetic-original")) {
		t.Fatal("cache contents leaked through snapshot inventory", err)
	}
	reader := *store
	reader.DB = fixturePublisher
	refs := []ProfileReference{{source.ID, first.Profiles[0].ID}}
	for _, device := range []string{"device-a", "device-b", "device-a"} {
		selection, err := reader.PrepareSelection(ctx, SelectionTarget{source.Owner, device}, refs, "wifi", now.Add(time.Hour).Unix(), now)
		if err != nil || selection == nil || lockSelection(t, selection, now) != nil {
			t.Fatal("permitted reader could not reuse the working snapshot", err)
		}
	}
	if requests.Load() != 1 {
		t.Fatal("a reader contacted the provider")
	}
	second := refresh("revalidate", "")
	if second.Snapshot.ID == first.Snapshot.ID || second.Snapshot.Hash != first.Snapshot.Hash ||
		second.Profiles[0].ID != first.Profiles[0].ID || second.Snapshot.Quota.Used != 2 {
		t.Fatal("304 must retain profile identity and update quota in a new observation")
	}
	third := refresh("no-validators", "")
	rejected := refresh("unsolicited", subscriptions.ErrInvalid.Error())
	if third.Snapshot.ID == second.Snapshot.ID || rejected.Snapshot.ID != third.Snapshot.ID || requests.Load() != 4 {
		t.Fatal("unsolicited 304 replaced a working response or caused a second request")
	}
}

func TestSQLServerResponseCacheFences(t *testing.T) {
	api, store, actor, now := databaseFixture(t)
	ctx := t.Context()
	source := sourceExample(now)
	source.Mode = "server"
	credential, err := json.Marshal(FetchCredential{URL: "https://provider.example.invalid/feed"})
	if err != nil {
		t.Fatal(err)
	}
	source, err = api.PutSource(ctx, actor, source, SecretPatch{Operation: "replace", Value: credential}, "create", now)
	if err != nil {
		t.Fatal(err)
	}
	claim := func(key string) Job {
		t.Helper()
		queued, err := api.Queue(ctx, actor, source.ID, source.Revision, key, nil, now)
		if err != nil {
			t.Fatal(err)
		}
		job, err := store.Claim(ctx, now)
		if err != nil || job.ID != queued.ID {
			t.Fatal("missing fetch job", err)
		}
		return job
	}
	initial := claim("initial")
	_, salt, _, _, err := store.JobInput(ctx, initial, now)
	if err != nil {
		t.Fatal(err)
	}
	profiles, err := subscriptions.Import(source.ID, salt, source.Format, []byte("http://cache.example.invalid:443"))
	if err != nil {
		t.Fatal(err)
	}
	sent := subscriptions.Cache{LastModified: "Wed, 21 Oct 2015 07:28:00 GMT"}
	first, err := store.Complete(ctx, initial, profiles, subscriptions.Quota{}, sent, now)
	if err != nil {
		t.Fatal(err)
	}
	job := claim("conditional")
	got, meta, body, err := store.syncCache(ctx, job, now, false)
	if err != nil || got != sent || meta.ID != "" || body != nil {
		t.Fatal("request preparation must read only validators", err)
	}
	// Even a valid ciphertext with identical validator values must be
	// rejected if it belongs to a different source, head or revision.
	var original []byte
	if err := fixtureOwner.QueryRowContext(ctx, `SELECT fetch_cache FROM catalog_sources WHERE id=$1`, source.ID).Scan(&original); err != nil {
		t.Fatal(err)
	}
	setCache := func(value []byte) {
		t.Helper()
		if _, err := fixtureOwner.ExecContext(ctx, `UPDATE catalog_sources SET fetch_cache=$2 WHERE id=$1`, source.ID, value); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := json.Marshal(sent)
	if err != nil {
		t.Fatal(err)
	}
	for _, scope := range []string{
		aad("active-fetch-cache", "other/"+first.ID, source.Revision),
		aad("active-fetch-cache", source.ID+"/other", source.Revision),
		aad("active-fetch-cache", source.ID+"/"+first.ID, source.Revision+1),
	} {
		misbound, err := store.seal(raw, scope)
		if err != nil {
			t.Fatal(err)
		}
		setCache(misbound)
		got, meta, body, err := store.SyncCache(ctx, job, now)
		if !errors.Is(err, ErrUnavailable) || got != (subscriptions.Cache{}) || meta.ID != "" || body != nil {
			t.Fatal("foreign cache exposed a validator or a response", err)
		}
	}
	setCache(original)
	reject := func(work Job, original subscriptions.Cache, want error) {
		t.Helper()
		if _, err := store.complete(ctx, work, nil, subscriptions.Quota{}, sent, &original, now); !errors.Is(err, want) {
			t.Fatal("accepted a response without a matching conditional request", err)
		}
	}
	reject(job, subscriptions.Cache{}, subscriptions.ErrInvalid)
	reject(job, subscriptions.Cache{ETag: `"wrong"`}, ErrStale)
	if _, err = store.complete(ctx, job, profiles, subscriptions.Quota{}, sent, &sent, now); !errors.Is(err, subscriptions.ErrInvalid) {
		t.Fatal("accepted profiles alongside a 304", err)
	}
	now = now.Add(61 * time.Second)
	reclaimed, err := store.Claim(ctx, now)
	if err != nil || reclaimed.ID != job.ID || reclaimed.Lease == job.Lease {
		t.Fatal("expired lease not reclaimed", err)
	}
	reject(job, sent, ErrStale)
	if err = store.Fail(ctx, reclaimed, subscriptions.ErrRevoked.Error(), true, now); err != nil {
		t.Fatal(err)
	}
	retry := claim("after-denial")
	got, meta, body, err = store.SyncCache(ctx, retry, now)
	if err != nil || got != (subscriptions.Cache{}) || meta.ID != "" || body != nil {
		t.Fatal("revoked snapshot exposed as a cache hit", err)
	}
	reject(retry, sent, ErrStale)
	head, err := api.GetSource(ctx, actor, source.ID, now)
	if err != nil || head.ActiveSnapshot != first.ID || head.AccessState != "revoked" {
		t.Fatal("stale worker restored provider access", err)
	}
	// A full, successful response may establish a new working copy.
	restored, err := store.Complete(ctx, retry, profiles, subscriptions.Quota{}, sent, now)
	if err != nil || restored.ID == first.ID || restored.State != "active" {
		t.Fatal("full refresh did not restore the source", err)
	}
	oldJob := claim("before-edit")
	source.Name = "Edited synthetic source"
	source = mustSource(t, api, actor, source, "edit", now)
	reject(oldJob, sent, ErrStale)
	updated := claim("after-edit")
	got, meta, body, err = store.SyncCache(ctx, updated, now)
	if err != nil || got != (subscriptions.Cache{}) || meta.ID != "" || body != nil {
		t.Fatal("a prior revision supplied a cache hit", err)
	}
	reject(updated, sent, ErrStale)
}
