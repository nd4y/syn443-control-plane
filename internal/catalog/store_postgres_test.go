//go:build postgres

package catalog

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/subscriptions"
)

var fixtureOwner, fixtureAPI, fixtureWorker, fixturePublisher *sql.DB

func TestMain(m *testing.M) {
	if len(os.Args) == 2 && os.Args[1] == outboxWorkerFlag {
		runOutboxWorkerChild()
		os.Exit(1) // A child returning without being killed cannot pass the test.
	}
	dsn := os.Getenv("SYN443_TEST_DATABASE")
	u, e := url.Parse(dsn)
	if e != nil || u.Scheme != "postgres" || u.Hostname() != "127.0.0.1" {
		panic("owned loopback SQL fixture required")
	}
	fixtureOwner, e = sql.Open("pgx", dsn)
	if e != nil {
		panic("catalog fixture connection")
	}
	if _, e = fixtureOwner.Exec(Schema); e != nil {
		panic(e)
	}
	for _, role := range []struct {
		name   string
		target **sql.DB
	}{{"syn443_control_api", &fixtureAPI}, {"syn443_source_worker", &fixtureWorker}, {"syn443_identity_publisher", &fixturePublisher}} {
		password, e := random()
		if e != nil {
			panic("fixture entropy")
		}
		var statement string
		if e = fixtureOwner.QueryRow(`SELECT format('CREATE ROLE %I LOGIN NOINHERIT NOBYPASSRLS PASSWORD %L',$1::text,$2::text)`, role.name, password).Scan(&statement); e != nil {
			panic("fixture role declaration")
		}
		if _, e = fixtureOwner.Exec(statement); e != nil {
			panic("fixture role creation")
		}
		copy := *u
		copy.User = url.UserPassword(role.name, password)
		if role.target == &fixtureWorker {
			outboxWorkerLogin = password
		}
		*role.target, e = sql.Open("pgx", copy.String())
		if e != nil {
			panic("fixture restricted connection")
		}
		(*role.target).SetMaxOpenConns(4)
	}
	if _, e = fixtureOwner.Exec(Roles); e != nil {
		panic(e)
	}
	code := m.Run()
	fixtureWorker.Close()
	fixturePublisher.Close()
	fixtureAPI.Close()
	fixtureOwner.Close()
	os.Exit(code)
}
func databaseFixture(t *testing.T) (*Store, *Store, Actor, time.Time) {
	t.Helper()
	api, worker, actor, now, _ := databaseFixtureWithKey(t)
	return api, worker, actor, now
}
func databaseFixtureWithKey(t *testing.T) (*Store, *Store, Actor, time.Time, []byte) {
	t.Helper()
	if _, e := fixtureOwner.Exec(`TRUNCATE catalog_network_drafts,catalog_proofs,catalog_outbox,catalog_audit,catalog_operations,catalog_jobs,catalog_dependencies,catalog_snapshots,catalog_share_heads,catalog_source_grants,catalog_sources,catalog_resources,catalog_acl RESTART IDENTITY CASCADE`); e != nil {
		t.Fatal(e)
	}
	if _, e := fixtureOwner.Exec(`UPDATE catalog_clock SET second=0 WHERE id=true`); e != nil {
		t.Fatal(e)
	}
	key := make([]byte, 32)
	if _, e := rand.Read(key); e != nil {
		t.Fatal("fixture entropy")
	}
	api, e := NewStore(fixtureAPI, key)
	if e != nil {
		t.Fatal(e)
	}
	worker, e := NewStore(fixtureWorker, key)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now().UTC().Truncate(time.Second)
	actor := Actor{ID: "synthetic-admin", SessionUntil: now.Add(3 * time.Hour).Unix(), MFAUntil: now.Add(10 * time.Minute).Unix()}
	if _, e = fixtureOwner.Exec(`INSERT INTO catalog_acl(actor,action,target_kind,target_id,expires) VALUES($1,'*','*','*',$2)`, actor.ID, now.Add(24*time.Hour).Unix()); e != nil {
		t.Fatal(e)
	}
	return api, worker, actor, now, key
}
func sourceDraft(source Source) Source {
	source.State = ""
	source.ActiveSnapshot = ""
	source.CandidateSnapshot = ""
	source.LastSync = 0
	source.NextSync = 0
	source.LastResourceRevision = 0
	source.AccessState = ""
	return source
}
func mustSource(t *testing.T, s *Store, a Actor, source Source, request string, now time.Time) Source {
	t.Helper()
	v, e := s.PutSource(context.Background(), a, sourceDraft(source), SecretPatch{Operation: "keep"}, request, now)
	if e != nil {
		t.Fatal(e)
	}
	return v
}

func checkedSourceImpact(t *testing.T, refs SourceReferencePreview) string {
	t.Helper()
	raw, err := base64.RawURLEncoding.Strict().DecodeString(refs.ImpactHash)
	if err != nil || len(raw) != 32 || base64.RawURLEncoding.EncodeToString(raw) != refs.ImpactHash {
		t.Fatal("source review must be canonical unpadded base64url for 32 bytes")
	}
	return refs.ImpactHash
}

func mustSourceImpact(t *testing.T, s *Store, actor Actor, id string, now time.Time) string {
	t.Helper()
	detail, err := s.GetSourceDetail(t.Context(), actor, id, now)
	if err != nil || detail.ID != id {
		t.Fatal("source review unavailable", err)
	}
	return checkedSourceImpact(t, detail.RouteDependencies)
}

func mustRetireSource(t *testing.T, s *Store, actor Actor, source Source, impact, request string, now time.Time) Source {
	t.Helper()
	v, err := s.PutReviewedSource(t.Context(), actor, sourceDraft(source), SecretPatch{Operation: "keep"}, impact, request, now)
	if err != nil || v.Enabled || v.State != "disabled" || v.Revision != source.Revision+1 {
		t.Fatal("reviewed source retirement", err)
	}
	return v
}

func manualWork(t *testing.T, api, worker *Store, actor Actor, source Source, request, raw string, now time.Time) (Job, []subscriptions.Profile) {
	t.Helper()
	ctx := context.Background()
	queued, e := api.Queue(ctx, actor, source.ID, source.Revision, request, []byte(raw), now)
	if e != nil {
		t.Fatal(e)
	}
	job, e := worker.Claim(ctx, now)
	if e != nil || job.ID != queued.ID {
		t.Fatal("job not claimed")
	}
	input, salt, _, payload, e := worker.JobInput(ctx, job, now)
	if e != nil {
		t.Fatal(e)
	}
	profiles, e := subscriptions.Import(input.ID, salt, input.Format, payload)
	if e != nil {
		t.Fatal(e)
	}
	return job, profiles
}
func TestSQLSourcePersistenceRoleSeparationAndIdempotency(t *testing.T) {
	api, worker, actor, now := databaseFixture(t)
	ctx := context.Background()
	if api.RuntimeRole(ctx, false) != nil || worker.RuntimeRole(ctx, true) != nil || api.RuntimeRole(ctx, true) == nil {
		t.Fatal("runtime role guard")
	}
	source := sourceExample(now)
	created := mustSource(t, api, actor, source, "create-1", now)
	again, e := api.PutSource(ctx, actor, source, SecretPatch{Operation: "keep"}, "create-1", now)
	if e != nil || again.Revision != 1 || again.ID != created.ID {
		t.Fatal("lost response created another revision")
	}
	read, e := api.GetSource(ctx, actor, source.ID, now)
	if e != nil || read.Name != source.Name || read.Revision != 1 || read.State != "pending" {
		t.Fatal("source readback")
	}
	ordinary := Actor{ID: "synthetic-user", SessionUntil: actor.SessionUntil, MFAUntil: actor.MFAUntil}
	if _, e = api.GetSource(ctx, ordinary, source.ID, now); !errors.Is(e, ErrDenied) {
		t.Fatal("ordinary token became administrator")
	}
	if _, e = fixtureWorker.Exec(`INSERT INTO catalog_acl(actor,action,target_kind,target_id,expires) VALUES('forged','*','*','*',1)`); e == nil {
		t.Fatal("worker granted authority")
	}
	if _, e = fixtureAPI.Exec(`INSERT INTO catalog_acl(actor,action,target_kind,target_id,expires) VALUES('forged','*','*','*',1)`); e == nil {
		t.Fatal("API self-granted authority")
	}
	if _, e = fixtureWorker.Exec(`INSERT INTO catalog_audit(actor,action,target,request_id,observed_at,before_hash,after_hash,outcome) VALUES('forged','forged','','',1,'','','')`); e == nil {
		t.Fatal("worker impersonated administrator")
	}
	if _, e = fixtureAPI.Exec(`UPDATE catalog_sources SET owner='forged' WHERE id=$1`, source.ID); e == nil {
		t.Fatal("immutable source owner")
	}
	source.Name = "Changed"
	if _, e = api.PutSource(ctx, actor, source, SecretPatch{Operation: "keep"}, "create-1", now); !errors.Is(e, ErrConflict) {
		t.Fatal("operation request reused for another body")
	}
}
func TestSQLWorkingSnapshotAndQuarantinePreserveLastGood(t *testing.T) {
	api, worker, actor, now := databaseFixture(t)
	ctx := context.Background()
	base := sourceExample(now)
	base.ValidUntil = now.Add(72 * time.Hour).Unix()
	base.MaxStaleSeconds = 3600
	source := mustSource(t, api, actor, base, "create-1", now)
	var lines []string
	for i := 0; i < 5; i++ {
		lines = append(lines, fmt.Sprintf("http://node%d.example.invalid:443", i))
	}
	job, profiles := manualWork(t, api, worker, actor, source, "import-1", strings.Join(lines, "\n"), now)
	first, e := worker.Complete(ctx, job, profiles, subscriptions.Quota{}, subscriptions.Cache{ETag: `"working"`}, now)
	if e != nil || first.State != "active" {
		t.Fatal("first promotion")
	}
	read, e := api.GetSource(ctx, actor, source.ID, now)
	if e != nil || read.ActiveSnapshot != first.ID || read.State != "active" {
		t.Fatal("active snapshot readback")
	}
	job, profiles = manualWork(t, api, worker, actor, source, "import-2", strings.Join(lines[:3], "\n"), now.Add(time.Second))
	second, e := worker.Complete(ctx, job, profiles, subscriptions.Quota{}, subscriptions.Cache{}, now.Add(time.Second))
	if e != nil || second.State != "quarantined" || second.Reason != "excessive_removal" {
		t.Fatal("candidate not quarantined")
	}
	read, e = api.GetSource(ctx, actor, source.ID, now.Add(time.Second))
	if e != nil || read.ActiveSnapshot != first.ID || read.CandidateSnapshot != second.ID {
		t.Fatal("last good replaced by quarantine")
	}
	if _, e = fixtureWorker.Exec(`UPDATE catalog_snapshots SET content_hash='forged' WHERE id=$1`, first.ID); e == nil {
		t.Fatal("snapshot mutated")
	}
	var count int
	if e = fixtureOwner.QueryRow(`SELECT count(*) FROM catalog_outbox`).Scan(&count); e != nil || count != 2 {
		t.Fatal("transactional outbox")
	}
	// Stale data is never presented as fresh solely because its row exists.
	if _, e = fixtureOwner.Exec(`UPDATE catalog_sources SET state='active' WHERE id=$1`, source.ID); e != nil {
		t.Fatal(e)
	}
	read, e = api.GetSource(ctx, actor, source.ID, now.Add(3601*time.Second))
	if e != nil || read.State != "stale" {
		t.Fatalf("expired snapshot state=%q error=%v", read.State, e)
	}
}
func TestSQLWorkerQuarantinesUnsupportedImportsWithoutReplacingSnapshot(t *testing.T) {
	const working = "https://working.example.invalid:443"
	const xray = `{"outbounds":[{"protocol":"http","settings":{"servers":[{"address":"working.example.invalid","port":443}]}}]}`
	const user = `{"outbounds":[{"protocol":"http","settings":{"servers":[{"address":"proxy.example.invalid","port":443,"users":[{"user":"fixture","pass":"opaque",%s}]}]}}]}`
	for _, tc := range []struct {
		name, format, valid, rejected, reason string
	}{
		{"protocol", "uri", working, working + "\nunknown://proxy.example.invalid:443", "subscription_unsupported_protocol"},
		{"field", "uri", working, working + "\nhttps://proxy.example.invalid?secret=opaque", "subscription_unsupported_field"},
		{"level", "xray", xray, fmt.Sprintf(user, `"level":0`), "subscription_xray_user_metadata"},
		{"email", "xray", xray, fmt.Sprintf(user, `"email":"opaque"`), "subscription_xray_user_metadata"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			api, store, actor, now := databaseFixture(t)
			base := sourceExample(now)
			base.Format = tc.format
			source := mustSource(t, api, actor, base, "create", now)
			worker := Worker{Store: store, Clock: func() time.Time { return now }}
			submit := func(request, payload string) Job {
				t.Helper()
				queued, err := api.Queue(ctx, actor, source.ID, source.Revision, request, []byte(payload), now)
				if err != nil {
					t.Fatal("manual import queue failed")
				}
				job, err := worker.ProcessOne(ctx)
				if err != nil || job.ID != queued.ID {
					t.Fatal("worker did not finish the queued import")
				}
				return job
			}
			if submit("initial", tc.valid).Phase != "succeeded" {
				t.Fatal("valid import failed")
			}
			previous, err := api.GetSource(ctx, actor, source.ID, now)
			if err != nil || previous.State != "active" || previous.ActiveSnapshot == "" || previous.AccessState != "allowed" {
				t.Fatal("missing authorized baseline")
			}
			now = now.Add(time.Second)
			job := submit("reject", tc.rejected)
			if job.Phase != "failed" || job.Reason != tc.reason {
				t.Fatal("worker did not return the expected terminal code")
			}
			view, err := api.GetJob(ctx, actor, job.ID, now)
			if err != nil || view.Job.Phase != "failed" || view.Job.Reason != tc.reason || view.Job.Attempts != 1 || view.LeaseExpiresAt != 0 {
				t.Fatal("unexpected public job receipt")
			}
			current, err := api.GetSource(ctx, actor, source.ID, now)
			if err != nil || current.State != "quarantined" || current.AccessState != previous.AccessState ||
				current.ActiveSnapshot != previous.ActiveSnapshot || current.CandidateSnapshot != previous.CandidateSnapshot {
				t.Fatal("unsupported import changed snapshot authority")
			}
			active, err := api.GetSnapshot(ctx, actor, source.ID, "", now)
			if err != nil || active.Snapshot.ID != previous.ActiveSnapshot || active.Snapshot.State != "active" || len(active.Profiles) != 1 {
				t.Fatal("working snapshot no longer readable")
			}
			var erased bool
			var snapshots, receipts int
			err = fixtureOwner.QueryRowContext(ctx, `SELECT payload IS NULL AND lease='',
				(SELECT count(*) FROM catalog_snapshots WHERE source_id=$1),
				(SELECT count(*) FROM catalog_audit WHERE target=$1 AND request_id=$2 AND action='source.sync' AND outcome=$3)
				FROM catalog_jobs WHERE id=$2`, source.ID, job.ID, tc.reason).Scan(&erased, &snapshots, &receipts)
			if err != nil || !erased || snapshots != 1 || receipts != 1 {
				t.Fatal("failed import retained input, published a partial snapshot or lost its audit receipt")
			}
		})
	}
}

func TestSQLReferenceRemovalAndConfirmedExpiry(t *testing.T) {
	api, worker, actor, now := databaseFixture(t)
	ctx := context.Background()
	source := mustSource(t, api, actor, sourceExample(now), "create", now)
	raw := "http://one.example.invalid:443\nhttp://two.example.invalid:443"
	job, profiles := manualWork(t, api, worker, actor, source, "import", raw, now)
	first, e := worker.Complete(ctx, job, profiles, subscriptions.Quota{Known: true, Limit: 100, Used: 1, ExpiresAt: now.Add(time.Hour).Unix()}, subscriptions.Cache{}, now)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = fixtureOwner.Exec(`INSERT INTO catalog_dependencies(owner,layer_id,layer_revision,source_id,profile_id) VALUES($1,'layer-a',1,$2,$3)`, source.Owner, source.ID, profiles[1].ID); e != nil {
		t.Fatal(e)
	}
	job, profiles = manualWork(t, api, worker, actor, source, "remove", strings.Split(raw, "\n")[0], now.Add(time.Second))
	candidate, e := worker.Complete(ctx, job, profiles, subscriptions.Quota{}, subscriptions.Cache{}, now.Add(time.Second))
	if e != nil || candidate.Reason != "referenced_profile_removed" {
		t.Fatal("referenced dependency not fenced")
	}
	if candidate.ValidUntil != first.ValidUntil {
		t.Fatal("missing quota header extended provider expiry")
	}
	job, _ = manualWork(t, api, worker, actor, source, "expired", raw, now.Add(2*time.Second))
	if e = worker.Fail(ctx, job, "subscription_expired", true, now.Add(2*time.Second)); e != nil {
		t.Fatal(e)
	}
	read, e := api.GetSource(ctx, actor, source.ID, now.Add(2*time.Second))
	if e != nil || read.State != "expired" || read.ActiveSnapshot != first.ID {
		t.Fatal("confirmed expiry is not ordinary cached success")
	}
}
func TestSQLLateWorkersCancelAndSourceChangesCannotCommit(t *testing.T) {
	api, worker, actor, now := databaseFixture(t)
	ctx := context.Background()
	source := mustSource(t, api, actor, sourceExample(now), "create", now)
	other := sourceExample(now)
	other.ID = "source-b"
	other = mustSource(t, api, actor, other, "create-b", now)
	job, profiles := manualWork(t, api, worker, actor, source, "import", "http://proxy.example.invalid:443", now)
	forged := job
	forged.SourceID = other.ID
	if _, _, _, _, e := worker.JobInput(ctx, forged, now); !errors.Is(e, ErrStale) {
		t.Fatal("lease crossed sources")
	}
	if e := api.Cancel(ctx, actor, job.ID, "cancel", now); e != nil {
		t.Fatal(e)
	}
	if _, e := worker.Complete(ctx, job, profiles, subscriptions.Quota{}, subscriptions.Cache{}, now); !errors.Is(e, ErrStale) {
		t.Fatal("cancelled late success committed")
	}
	job, profiles = manualWork(t, api, worker, actor, source, "import-2", "http://proxy.example.invalid:443", now)
	draft := source
	draft.Name = "New metadata"
	draft = mustSource(t, api, actor, draft, "edit", now)
	if _, e := worker.Complete(ctx, job, profiles, subscriptions.Quota{}, subscriptions.Cache{}, now); !errors.Is(e, ErrStale) {
		t.Fatal("old source revision committed")
	}
	read, e := api.GetSource(ctx, actor, source.ID, now)
	if e != nil || read.Revision != draft.Revision || read.ActiveSnapshot != "" {
		t.Fatal("source edit overwritten")
	}
}
func TestSQLLeaseReclaimAndLostQueueResponse(t *testing.T) {
	api, worker, actor, now := databaseFixture(t)
	ctx := context.Background()
	source := mustSource(t, api, actor, sourceExample(now), "create", now)
	raw := []byte("http://proxy.example.invalid:443")
	first, e := api.Queue(ctx, actor, source.ID, source.Revision, "queue", raw, now)
	if e != nil {
		t.Fatal(e)
	}
	checkReplay := func(at time.Time, phase string, attempts int) {
		t.Helper()
		repeat, err := api.Queue(ctx, actor, source.ID, source.Revision, "queue", raw, at)
		if err != nil || repeat.ID != first.ID || repeat.Deadline != first.Deadline || repeat.Deadline != now.Unix()+900 ||
			repeat.Phase != phase || repeat.Attempts != attempts {
			t.Fatal("lost queue response changed job identity, deadline or progress", phase, err)
		}
		view, err := api.GetJob(ctx, actor, first.ID, at)
		if err != nil || view.Job != repeat || view.ObservedAt != at.Unix() {
			t.Fatal("replayed receipt disagrees with job read", phase, err)
		}
	}
	checkReplay(now, "queued", 0)
	old, e := worker.Claim(ctx, now)
	if e != nil {
		t.Fatal(e)
	}
	checkReplay(now.Add(time.Second), "running", 1)
	next, e := worker.Claim(ctx, now.Add(61*time.Second))
	if e != nil || next.ID != old.ID || next.Lease == old.Lease || next.Attempts != 2 {
		t.Fatal("crash lease not reclaimed")
	}
	checkReplay(now.Add(61*time.Second), "running", 2)
	if e = worker.releaseInterrupted(ctx, old, now.Add(62*time.Second)); e != nil {
		t.Fatal(e)
	}
	if _, _, _, _, e = worker.JobInput(ctx, old, now.Add(62*time.Second)); !errors.Is(e, ErrStale) {
		t.Fatal("retired lease resurrected")
	}
	if e = worker.Abandon(ctx, old, now.Add(62*time.Second)); e != nil {
		t.Fatal(e)
	}
	if _, _, _, _, e = worker.JobInput(ctx, next, now.Add(62*time.Second)); e != nil {
		t.Fatal("old worker cancelled new lease")
	}
	_, salt, _, payload, e := worker.JobInput(ctx, next, now.Add(62*time.Second))
	if e != nil {
		t.Fatal(e)
	}
	profiles, e := subscriptions.Import(source.ID, salt, source.Format, payload)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = worker.Complete(ctx, next, profiles, subscriptions.Quota{}, subscriptions.Cache{}, now.Add(62*time.Second)); e != nil {
		t.Fatal(e)
	}
	checkReplay(now.Add(63*time.Second), "succeeded", 2)
}

func TestSQLQueueReplayRechecksReadGrantAndRejectsConflict(t *testing.T) {
	api, worker, admin, now := databaseFixture(t)
	ctx := context.Background()
	source := mustSource(t, api, admin, sourceExample(now), "create", now)
	operator := Actor{ID: "queue-operator", SessionUntil: admin.SessionUntil}
	at := func(seconds int) time.Time { return now.Add(time.Duration(seconds) * time.Second) }
	if _, err := fixtureOwner.Exec(`INSERT INTO catalog_acl(actor,action,target_kind,target_id,expires) VALUES
		($1,'sources.sync','user',$2,$3), ($1,'sources.read','user','other-owner',$3)`,
		operator.ID, source.Owner, operator.SessionUntil); err != nil {
		t.Fatal(err)
	}
	raw := []byte("http://proxy.example.invalid:443")
	queue := func(when time.Time) (Job, error) {
		return api.Queue(ctx, operator, source.ID, source.Revision, "queue", raw, when)
	}
	first, err := queue(now)
	if err != nil || first.ID == "" || first.Deadline != now.Unix()+900 {
		t.Fatal("initial sync receipt", err)
	}
	check := func(seconds int, phase string, attempts int, reason string, readable bool) {
		t.Helper()
		when := at(seconds)
		full, err := api.GetJob(ctx, admin, first.ID, when)
		if err != nil || full.Job.Phase != phase || full.Job.Attempts != attempts || full.Job.Reason != reason ||
			full.Job.Deadline != first.Deadline {
			t.Fatal("unexpected job state", phase, err)
		}
		want := full.Job
		view, err := api.GetJob(ctx, operator, first.ID, when)
		if readable {
			if err != nil || view != full {
				t.Fatal("scoped reader lost job visibility", err)
			}
		} else {
			if !errors.Is(err, ErrDenied) || view != (JobView{}) {
				t.Fatal("sync-only job read exposed metadata", err)
			}
			want.Attempts, want.Reason = 0, ""
		}
		got, err := queue(when)
		if err != nil || got != want {
			t.Fatal("replay did not honor current read scope", phase, readable, err)
		}
	}
	check(1, "queued", 0, "", false)
	job, err := worker.Claim(ctx, at(2))
	if err != nil || job.ID != first.ID {
		t.Fatal("claim", err)
	}
	check(3, "running", 1, "", false)
	if err = worker.Fail(ctx, job, "subscription_fetch_unavailable", false, at(4)); err != nil {
		t.Fatal(err)
	}
	check(5, "queued", 1, "subscription_fetch_unavailable", false)
	if _, err = fixtureOwner.Exec(`INSERT INTO catalog_acl(actor,action,target_kind,target_id,expires)
		VALUES($1,'sources.read','user',$2,$3)`, operator.ID, source.Owner, at(15).Unix()); err != nil {
		t.Fatal(err)
	}
	check(6, "queued", 1, "subscription_fetch_unavailable", true)
	job, err = worker.Claim(ctx, at(11))
	if err != nil || job.ID != first.ID || job.Attempts != 2 {
		t.Fatal("retry", err)
	}
	if err = worker.Fail(ctx, job, "subscription_invalid", true, at(12)); err != nil {
		t.Fatal(err)
	}
	check(13, "failed", 2, "subscription_invalid", true)
	for _, conflict := range []struct {
		revision int64
		body     []byte
	}{{source.Revision, []byte("different")}, {source.Revision + 1, raw}} {
		got, err := api.Queue(ctx, operator, source.ID, conflict.revision, "queue", conflict.body, at(14))
		if !errors.Is(err, ErrConflict) || got != (Job{}) {
			t.Fatal("conflicting replay exposed a receipt", err)
		}
	}
	check(15, "failed", 2, "subscription_invalid", false)
	if _, err = fixtureOwner.Exec(`DELETE FROM catalog_acl WHERE actor=$1 AND action='sources.sync'`, operator.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = fixtureOwner.Exec(`UPDATE catalog_acl SET expires=$3 WHERE actor=$1 AND action='sources.read' AND target_id=$2`,
		operator.ID, source.Owner, operator.SessionUntil); err != nil {
		t.Fatal(err)
	}
	if view, err := api.GetJob(ctx, operator, first.ID, at(16)); err != nil || view.Job.Attempts != 2 || view.Job.Reason != "subscription_invalid" {
		t.Fatal("read-only operator lost permitted progress", err)
	}
	if got, err := queue(at(16)); !errors.Is(err, ErrDenied) || got != (Job{}) {
		t.Fatal("replay bypassed revoked sync permission", err)
	}
	var jobs, audits int
	if err = fixtureOwner.QueryRow(`SELECT (SELECT count(*) FROM catalog_jobs WHERE source_id=$1),
		(SELECT count(*) FROM catalog_audit WHERE actor=$2 AND action='source.sync' AND request_id='queue')`,
		source.ID, operator.ID).Scan(&jobs, &audits); err != nil || jobs != 1 || audits != 1 {
		t.Fatal("replay duplicated job or audit", err)
	}
}

// A locked ACL row is not a permanent grant. Advance only the durable clock
// once PostgreSQL has observed the real waiter, without sleeping to a deadline.
func TestSQLRetirementRechecksTimeAfterLocks(t *testing.T) {
	for _, boundary := range []string{"acl", "session", "extension", "source", "receipt", "replay-acl", "unchanged"} {
		t.Run(boundary, func(t *testing.T) {
			api, _, actor, now := databaseFixture(t)
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			future := now.Add(2 * time.Minute)
			draft := sourceExample(now)
			if boundary == "source" {
				draft.ValidUntil = future.Unix()
			}
			current := mustSource(t, api, actor, draft, "create", now)
			draft.Revision, draft.Enabled = current.Revision, false
			impact := mustSourceImpact(t, api, actor, draft.ID, now)
			replay := boundary == "receipt" || boundary == "replay-acl"
			if replay {
				mustRetireSource(t, api, actor, draft, impact, "retire", now)
			}
			want := ErrDenied
			switch boundary {
			case "acl", "replay-acl":
				if _, err := fixtureOwner.ExecContext(ctx, `UPDATE catalog_acl SET expires=$2 WHERE actor=$1`, actor.ID, future.Unix()); err != nil {
					t.Fatal(err)
				}
			case "session":
				actor.SessionUntil = future.Unix()
			case "extension":
				draft.ValidUntil++
				actor.MFAUntil = future.Unix()
			case "source":
				want = ErrConflict
			case "receipt":
				if _, err := fixtureOwner.ExecContext(ctx, `UPDATE catalog_operations SET expires=$2 WHERE actor=$1 AND request_id='retire'`, actor.ID, future.Unix()); err != nil {
					t.Fatal(err)
				}
				want = ErrConflict
			case "unchanged":
				want = nil
			}

			block, err := fixtureOwner.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer block.Rollback()
			gate := SourceMembershipLock + draft.ID
			if replay {
				gate = actor.ID + "/retire"
			}
			if _, err = block.ExecContext(ctx, `SELECT pg_advisory_xact_lock_shared(hashtextextended($1,0))`, gate); err != nil {
				t.Fatal(err)
			}
			var blocker int
			if err = block.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&blocker); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() {
				_, err := api.PutReviewedSource(ctx, actor, draft, SecretPatch{Operation: "keep"}, impact, "retire", now)
				done <- err
			}()
			for {
				var waiting bool
				err = fixtureOwner.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM pg_stat_activity WHERE usename='syn443_control_api'
					AND datname=current_database() AND $1=ANY(pg_blocking_pids(pid)))`, blocker).Scan(&waiting)
				if err != nil {
					t.Fatal(err)
				}
				if waiting {
					break
				}
				select {
				case err := <-done:
					t.Fatal("did not wait on the expected transaction", err)
				case <-ctx.Done():
					t.Fatal("timed out waiting for the writer")
				case <-time.After(10 * time.Millisecond):
				}
			}
			if _, err = api.Now(ctx, future); err != nil {
				t.Fatal(err)
			}
			if err = block.Commit(); err != nil {
				t.Fatal(err)
			}
			if err = <-done; !errors.Is(err, want) {
				t.Fatal("wrong outcome after grant or review boundary", err)
			}
			var revision int64
			var enabled bool
			var receipts, audits int
			err = fixtureOwner.QueryRowContext(ctx, `SELECT revision,enabled,
				(SELECT count(*) FROM catalog_operations WHERE actor=$2 AND request_id='retire'),
				(SELECT count(*) FROM catalog_audit WHERE actor=$2 AND request_id='retire')
				FROM catalog_sources WHERE id=$1`, draft.ID, actor.ID).Scan(&revision, &enabled, &receipts, &audits)
			expected := 0
			if replay || want == nil {
				expected = 1
			}
			if err != nil || revision != draft.Revision+int64(expected) || enabled != (expected == 0) || receipts != expected || audits != expected {
				t.Fatal("incorrect source, receipt or audit after a lock wait", err)
			}
		})
	}
}

func TestSQLSourceRetirementRequiresCurrentAuthorizedImpact(t *testing.T) {
	api, _, actor, now := databaseFixture(t)
	ctx := t.Context()
	keep := SecretPatch{Operation: "keep"}
	form := sourceExample(now)
	form.ValidUntil = now.Add(time.Minute).Unix()
	created := mustSource(t, api, actor, form, "create", now)
	detail, err := api.GetSourceDetail(ctx, actor, form.ID, now)
	if err != nil || detail.Revision != created.Revision || !detail.Enabled || detail.RouteDependencies.Incomplete ||
		len(detail.RouteDependencies.ProfileIDs) != 0 || detail.RouteDependencies.LayerReferences != 0 || detail.RouteDependencies.PublishedReferences != 0 {
		t.Fatal("empty source dependency review", err)
	}
	impact := checkedSourceImpact(t, detail.RouteDependencies)
	other := form
	other.ID, other.Enabled = "other-manual", false
	if _, err = api.PutReviewedSource(ctx, actor, other, keep, impact, "unexpected-create", now); !errors.Is(err, ErrInvalid) {
		t.Fatal("review accepted on creation", err)
	}
	other.Enabled = true
	mustSource(t, api, actor, other, "create-other", now)
	form.Revision = created.Revision
	if _, err = api.PutReviewedSource(ctx, actor, form, keep, impact, "unexpected-edit", now); !errors.Is(err, ErrInvalid) {
		t.Fatal("review accepted on ordinary enabled edit", err)
	}

	retire := form
	retire.Enabled = false
	if _, err = api.PutSource(ctx, actor, retire, keep, "no-review", now); !errors.Is(err, ErrConflict) {
		t.Fatal("empty dependency set bypassed review", err)
	}
	for i, malformed := range []string{impact + "=", impact + "\n", impact[:42], strings.Repeat("A", 42) + "B"} {
		if _, err = api.PutReviewedSource(ctx, actor, retire, keep, malformed, fmt.Sprintf("bad-review-%d", i), now); !errors.Is(err, ErrInvalid) {
			t.Fatal("accepted malformed or noncanonical review", i, err)
		}
	}
	foreign := mustSourceImpact(t, api, actor, other.ID, now)
	if _, err = api.PutReviewedSource(ctx, actor, retire, keep, foreign, "foreign-source", now); !errors.Is(err, ErrConflict) {
		t.Fatal("source review was transferable between empty sources", err)
	}

	colleague := actor
	colleague.ID = "other-reviewer"
	if _, err = fixtureOwner.Exec(`INSERT INTO catalog_acl(actor,action,target_kind,target_id,expires) VALUES
		($1,'sources.read','user',$2,$3),($1,'sources.write','user',$2,$3)`, colleague.ID, form.Owner, actor.SessionUntil); err != nil {
		t.Fatal(err)
	}
	own := mustSourceImpact(t, api, colleague, form.ID, now)
	if _, err = api.PutReviewedSource(ctx, colleague, retire, keep, impact, "foreign-actor", now); !errors.Is(err, ErrConflict) {
		t.Fatal("another operator reused the review", err)
	}
	if _, err = fixtureOwner.Exec(`DELETE FROM catalog_acl WHERE actor=$1 AND action='sources.read'`, colleague.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = api.GetSourceDetail(ctx, colleague, form.ID, now); !errors.Is(err, ErrDenied) {
		t.Fatal("write permission granted review access", err)
	}
	if _, err = api.PutReviewedSource(ctx, colleague, retire, keep, own, "revoked-read", now); !errors.Is(err, ErrDenied) {
		t.Fatal("lost read grant survived review", err)
	}

	form.Name = "Edited before expiry"
	updated := mustSource(t, api, actor, form, "edit", now)
	retire = sourceDraft(updated)
	retire.Enabled = false
	if _, err = api.PutReviewedSource(ctx, actor, retire, keep, impact, "old-revision-review", now); !errors.Is(err, ErrConflict) {
		t.Fatal("old review accepted on the new source revision", err)
	}
	impact = mustSourceImpact(t, api, actor, form.ID, now)
	// No source revision, layer or profile changed while its lease elapsed.
	at := time.Unix(form.ValidUntil, 0)
	expired, err := api.GetSourceDetail(ctx, actor, form.ID, at)
	if err != nil || expired.State != "expired" || expired.Revision != updated.Revision || !expired.Enabled {
		t.Fatal("retirement attempts changed the source", err)
	}
	if _, err = api.PutReviewedSource(ctx, actor, retire, keep, impact, "old-status", at); !errors.Is(err, ErrConflict) {
		t.Fatal("status change did not invalidate the review", err)
	}
	review := checkedSourceImpact(t, expired.RouteDependencies)
	disabled := mustRetireSource(t, api, actor, retire, review, "reviewed", at)
	retire.Revision = disabled.Revision
	if _, err = api.PutReviewedSource(ctx, actor, retire, keep, review, "unexpected-disabled-edit", at); !errors.Is(err, ErrInvalid) {
		t.Fatal("review accepted on already disabled source", err)
	}
	retire.Name = "Edited while disabled"
	if got, err := api.PutSource(ctx, actor, retire, keep, "disabled-edit", at); err != nil || got.Enabled ||
		got.Name != retire.Name || got.Revision != disabled.Revision+1 {
		t.Fatal("ordinary disabled edit required a review", err)
	}
}

func TestSQLWithdrawFetchCredentialWithoutRenewingSource(t *testing.T) {
	for _, mode := range []string{"server", "device"} {
		t.Run(mode, func(t *testing.T) {
			api, worker, actor, now := databaseFixture(t)
			ctx := context.Background()
			form := sourceExample(now)
			form.Mode = mode
			if mode == "device" {
				form.FetchDeviceID = "synthetic-device"
				form.ValidUntil = now.Add(time.Second).Unix()
			}
			replace := SecretPatch{Operation: "replace", Value: []byte(`{"url":"https://provider.example.invalid/subscription"}`)}
			remove := SecretPatch{Operation: "delete"}
			created, err := api.PutSource(ctx, actor, form, replace, "create", now)
			if err != nil {
				t.Fatal(err)
			}
			form.Revision = created.Revision
			if _, err = api.PutSource(ctx, actor, form, remove, "remove-enabled", now); !errors.Is(err, ErrInvalid) {
				t.Fatal("enabled source accepted missing credentials")
			}
			var claimed Job
			if mode == "server" {
				queued, err := api.Queue(ctx, actor, form.ID, form.Revision, "schedule", nil, now)
				if err != nil {
					t.Fatal(err)
				}
				claimed, err = worker.Claim(ctx, now)
				if err != nil || claimed.ID != queued.ID {
					t.Fatal("missing claimed job")
				}
				if _, _, credential, _, err := worker.JobInput(ctx, claimed, now); err != nil || len(credential) == 0 {
					t.Fatal("active worker did not receive its original credential")
				}
			}

			at := now.Add(time.Second)
			form.Enabled = false
			impact := mustSourceImpact(t, api, actor, form.ID, at)
			withoutMFA := actor
			withoutMFA.MFAUntil = at.Unix()
			if _, err = api.PutReviewedSource(ctx, withoutMFA, form, remove, impact, "denied", at); !errors.Is(err, ErrReauthentication) {
				t.Fatal("withdrawal did not require current MFA")
			}
			disabled, err := api.PutReviewedSource(ctx, actor, form, remove, impact, "withdraw", at)
			if err != nil || disabled.Enabled || disabled.State != "disabled" || disabled.ValidUntil != form.ValidUntil ||
				disabled.Revision != created.Revision+1 {
				t.Fatal("withdrawal changed lease or failed", err)
			}
			retry, err := api.PutReviewedSource(ctx, actor, form, remove, impact, "withdraw", at)
			if err != nil || retry.Revision != disabled.Revision {
				t.Fatal("withdrawal replay changed revision", err)
			}
			var removed bool
			if err = fixtureOwner.QueryRow(`SELECT secrets IS NULL FROM catalog_sources WHERE id=$1`, form.ID).Scan(&removed); err != nil || !removed {
				t.Fatal("credential remained in the current stored source")
			}
			if mode == "server" {
				if _, _, _, _, err := worker.JobInput(ctx, claimed, at); !errors.Is(err, ErrStale) {
					t.Fatal("withdrawn source supplied another credential")
				}
			}
			form.Enabled, form.Revision, form.ValidUntil = true, disabled.Revision, at.Add(time.Hour).Unix()
			if _, err = api.PutSource(ctx, actor, form, SecretPatch{Operation: "keep"}, "resume-missing", at); !errors.Is(err, ErrInvalid) {
				t.Fatal("previous credential was resurrected")
			}
			restored, err := api.PutSource(ctx, actor, form, replace, "resume-new", at)
			if err != nil || !restored.Enabled || restored.Revision != disabled.Revision+1 {
				t.Fatal("explicit replacement failed", err)
			}
		})
	}
}

func TestSQLConcurrentScheduleAndClaimsDoNotDuplicate(t *testing.T) {
	api, worker, actor, now := databaseFixture(t)
	ctx := context.Background()
	source := sourceExample(now)
	source.Mode = "server"
	secret, _ := json.Marshal(FetchCredential{URL: "https://proxy.example.invalid/subscription"})
	source, e := api.PutSource(ctx, actor, source, SecretPatch{Operation: "replace", Value: secret}, "create", now)
	if e != nil {
		t.Fatal(e)
	}
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); _, e := worker.Schedule(ctx, now); errs <- e }()
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		if e != nil {
			t.Fatal(e)
		}
	}
	var count int
	if e = fixtureOwner.QueryRow(`SELECT count(*) FROM catalog_jobs WHERE source_id=$1`, source.ID).Scan(&count); e != nil || count != 1 {
		t.Fatal("scheduler created duplicate jobs")
	}
	claims := make(chan Job, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			j, e := worker.Claim(ctx, now)
			if e != nil {
				t.Error(e)
			}
			claims <- j
		}()
	}
	wg.Wait()
	close(claims)
	claimed := 0
	for j := range claims {
		if j.ID != "" {
			claimed++
		}
	}
	if claimed != 1 {
		t.Fatal("job had multiple concurrent owners")
	}
	// Plain source/credential values cannot be recovered from the stored records.
	var spec, stored []byte
	if e = fixtureOwner.QueryRow(`SELECT spec,secrets FROM catalog_sources WHERE id=$1`, source.ID).Scan(&spec, &stored); e != nil {
		t.Fatal(e)
	}
	if bytes.Contains(stored, []byte("proxy.example.invalid")) || bytes.Contains(spec, []byte("Synthetic source")) {
		t.Fatal("unencrypted source state")
	}
}

func TestSQLProtectedCacheAndSourceCredentialsRemainScoped(t *testing.T) {
	api, worker, actor, now := databaseFixture(t)
	ctx := context.Background()
	source := mustSource(t, api, actor, sourceExample(now), "create", now)
	job, profiles := manualWork(t, api, worker, actor, source, "first", "http://proxy.example.invalid:443", now)
	cache, meta, old, e := worker.SyncCache(ctx, job, now)
	if e != nil || cache.ETag != "" || meta.ID != "" || len(old) != 0 {
		t.Fatal("empty cache became known")
	}
	first, e := worker.Complete(ctx, job, profiles, subscriptions.Quota{}, subscriptions.Cache{ETag: `"cached-version"`}, now)
	if e != nil {
		t.Fatal(e)
	}
	job, _ = manualWork(t, api, worker, actor, source, "next", "http://proxy.example.invalid:443", now.Add(time.Second))
	cache, meta, old, e = worker.SyncCache(ctx, job, now.Add(time.Second))
	if e != nil || cache.ETag != `"cached-version"` || meta.ID != first.ID || len(old) != 1 {
		t.Fatal("working cache lost its source snapshot")
	}
	legacy, e := worker.seal([]byte(`{"ETag":"legacy"}`), aad("fetch-cache", source.ID, source.Revision))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = fixtureOwner.Exec(`UPDATE catalog_sources SET fetch_cache=$2 WHERE id=$1`, source.ID, legacy); e != nil {
		t.Fatal(e)
	}
	cache, meta, old, e = worker.SyncCache(ctx, job, now.Add(time.Second))
	if e != nil || cache.ETag != "" || meta.ID != first.ID || len(old) != 1 {
		t.Fatal("unbound legacy validators were reused or blocked a full refresh", e)
	}
	if e = api.Cancel(ctx, actor, job.ID, "cancel", now.Add(time.Second)); e != nil {
		t.Fatal(e)
	}
	if _, _, _, e = worker.SyncCache(ctx, job, now.Add(time.Second)); !errors.Is(e, ErrStale) {
		t.Fatal("cancelled cache reader")
	}
	server := sourceExample(now)
	server.ID = "server-source"
	server.Mode = "server"
	credential, _ := json.Marshal(FetchCredential{URL: "https://proxy.example.invalid/subscription", Headers: map[string]string{"Authorization": "Bearer synthetic-only"}})
	server, e = api.PutSource(ctx, actor, server, SecretPatch{Operation: "replace", Value: credential}, "server", now)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = worker.Schedule(ctx, now); e != nil {
		t.Fatal(e)
	}
	var nextSync int64
	if e = fixtureOwner.QueryRow(`SELECT next_sync FROM catalog_sources WHERE id=$1`, server.ID).Scan(&nextSync); e != nil ||
		nextSync < now.Unix()+server.RefreshSeconds || nextSync > now.Unix()+server.RefreshSeconds+server.RefreshSeconds/10 {
		t.Fatal("scheduled refresh violated configured interval or jitter bounds", e)
	}
	job, e = worker.Claim(ctx, now)
	if e != nil || job.SourceID != server.ID {
		t.Fatal("server source claim")
	}
	_, _, secret, _, e := worker.JobInput(ctx, job, now)
	if e != nil || !bytes.Contains(secret, []byte("synthetic-only")) {
		t.Fatal("worker lost addressed credential")
	}
	if e = worker.Fail(ctx, job, "subscription_fetch_unavailable", false, now); e != nil {
		t.Fatal(e)
	}
	var retryAt int64
	if e = fixtureOwner.QueryRow(`SELECT not_before FROM catalog_jobs WHERE id=$1`, job.ID).Scan(&retryAt); e != nil ||
		retryAt < now.Unix()+5 || retryAt > now.Unix()+6 {
		t.Fatal("retry violated configured backoff or jitter bounds", e)
	}
	if j, e := worker.Claim(ctx, now); e != nil || j.ID != "" {
		t.Fatal("retry ignored backoff")
	}
	job, e = worker.Claim(ctx, now.Add(6*time.Second))
	if e != nil || job.Attempts != 2 {
		t.Fatal("bounded retry not admitted")
	}
	if e = worker.Fail(ctx, job, "untrusted raw error body", true, now.Add(6*time.Second)); e != nil {
		t.Fatal(e)
	}
	var reason string
	if e = fixtureOwner.QueryRow(`SELECT reason FROM catalog_jobs WHERE id=$1`, job.ID).Scan(&reason); e != nil || reason != "subscription_fetch_unavailable" {
		t.Fatal("untrusted reason persisted")
	}
}

func TestSQLLiveAuthorityMFARevisionAndCiphertextFailures(t *testing.T) {
	api, _, actor, now := databaseFixture(t)
	ctx := context.Background()
	source := sourceExample(now)
	source.Mode = "server"
	secret, _ := json.Marshal(FetchCredential{URL: "https://proxy.example.invalid/subscription"})
	staleMFA := actor
	staleMFA.MFAUntil = now.Unix()
	if _, e := api.PutSource(ctx, staleMFA, source, SecretPatch{Operation: "replace", Value: secret}, "no-mfa", now); !errors.Is(e, ErrDenied) {
		t.Fatal("secret mutation without fresh MFA")
	}
	created, e := api.PutSource(ctx, actor, source, SecretPatch{Operation: "replace", Value: secret}, "create", now)
	if e != nil {
		t.Fatal(e)
	}
	draft := source
	draft.Revision = created.Revision
	draft.Name = "Rename without reauth"
	updated, e := api.PutSource(ctx, staleMFA, draft, SecretPatch{Operation: "keep"}, "rename", now)
	if e != nil || updated.Revision != 2 {
		t.Fatal("scoped metadata edit unnecessarily required reauth")
	}
	if _, e = api.PutSource(ctx, actor, draft, SecretPatch{Operation: "keep"}, "stale-revision", now); !errors.Is(e, ErrConflict) {
		t.Fatal("stale editor overwrote revision")
	}
	draft.Revision = 2
	draft.ValidUntil += 60
	if _, e = api.PutSource(ctx, staleMFA, draft, SecretPatch{Operation: "keep"}, "weaken-expiry", now); !errors.Is(e, ErrDenied) {
		t.Fatal("expiry extended without fresh assurance")
	}
	expired := actor
	expired.SessionUntil = now.Unix()
	if _, e = api.GetSource(ctx, expired, source.ID, now); !errors.Is(e, ErrDenied) {
		t.Fatal("expired session read source")
	}
	var protected []byte
	if e = fixtureOwner.QueryRow(`SELECT spec FROM catalog_sources WHERE id=$1`, source.ID).Scan(&protected); e != nil {
		t.Fatal(e)
	}
	damaged := append([]byte(nil), protected...)
	damaged[len(damaged)-1] ^= 1
	if _, e = fixtureAPI.Exec(`UPDATE catalog_sources SET spec=$2 WHERE id=$1`, source.ID, damaged); e != nil {
		t.Fatal(e)
	}
	if _, e = api.GetSource(ctx, actor, source.ID, now); !errors.Is(e, ErrUnavailable) {
		t.Fatal("corrupt protected state was accepted")
	}
	if _, e = fixtureAPI.Exec(`UPDATE catalog_sources SET spec=$2 WHERE id=$1`, source.ID, protected); e != nil {
		t.Fatal(e)
	}
	if _, e = fixtureOwner.Exec(`UPDATE catalog_acl SET expires=$2 WHERE actor=$1`, actor.ID, now.Unix()); e != nil {
		t.Fatal(e)
	}
	if _, e = api.GetSource(ctx, actor, source.ID, now); !errors.Is(e, ErrDenied) {
		t.Fatal("withdrawn role remained effective")
	}
}

func TestSQLJobQuotasDeadlineAndCancelledTransaction(t *testing.T) {
	api, worker, actor, now := databaseFixture(t)
	ctx := context.Background()
	for i := 0; i < 9; i++ {
		source := sourceExample(now)
		source.ID = fmt.Sprintf("source-%d", i)
		source = mustSource(t, api, actor, source, fmt.Sprintf("create-%d", i), now)
		if _, e := api.Queue(ctx, actor, source.ID, source.Revision, fmt.Sprintf("import-%d", i), []byte("http://proxy.example.invalid:443"), now); e != nil {
			t.Fatal(e)
		}
	}
	for i := 0; i < 8; i++ {
		j, e := worker.Claim(ctx, now)
		if e != nil || j.ID == "" {
			t.Fatal("bounded admitted work")
		}
	}
	if j, e := worker.Claim(ctx, now); e != nil || j.ID != "" {
		t.Fatal("global active-work limit exceeded")
	}
	if _, e := worker.Claim(ctx, now.Add(901*time.Second)); e != nil {
		t.Fatal(e)
	}
	var count int
	if e := fixtureOwner.QueryRow(`SELECT count(*) FROM catalog_jobs WHERE phase='dead_letter'`).Scan(&count); e != nil || count != 9 {
		t.Fatal("job deadlines silently disappeared")
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	source := sourceExample(now)
	source.ID = "cancelled-source"
	if _, e := api.PutSource(cancelled, actor, source, SecretPatch{Operation: "keep"}, "cancelled-write", now); e == nil {
		t.Fatal("cancelled SQL operation acknowledged")
	}
	if e := fixtureOwner.QueryRow(`SELECT count(*) FROM catalog_sources WHERE id='cancelled-source'`).Scan(&count); e != nil || count != 0 {
		t.Fatal("cancelled write partially committed")
	}
}

func TestSQLMonotonicClockAndUnavailableDatabaseNeverAcknowledge(t *testing.T) {
	api, _, actor, now := databaseFixture(t)
	ctx := context.Background()
	first, e := api.Now(ctx, now)
	if e != nil {
		t.Fatal(e)
	}
	back, e := api.Now(ctx, now.Add(-24*time.Hour))
	if e != nil || !back.Equal(first) {
		t.Fatal("wall clock rollback extended authority")
	}
	closed, e := sql.Open("pgx", os.Getenv("SYN443_TEST_DATABASE"))
	if e != nil {
		t.Fatal("fixture setup")
	}
	closed.Close()
	dead, e := NewStore(closed, bytes.Repeat([]byte{3}, 32))
	if e != nil {
		t.Fatal(e)
	}
	source := sourceExample(now)
	job := Job{ID: "job-a", SourceID: source.ID, SourceRevision: 1, Attempts: 1}
	for _, call := range []func() error{
		func() error {
			_, e := dead.PutSource(ctx, actor, source, SecretPatch{Operation: "keep"}, "write", now)
			return e
		},
		func() error { _, e := dead.GetSource(ctx, actor, source.ID, now); return e },
		func() error {
			_, e := dead.Queue(ctx, actor, source.ID, 1, "queue", []byte("synthetic"), now)
			return e
		},
		func() error { _, e := dead.Claim(ctx, now); return e }, func() error { _, e := dead.Schedule(ctx, now); return e },
		func() error { return dead.Fail(ctx, job, "subscription_fetch_unavailable", false, now) },
		func() error { return dead.Cancel(ctx, actor, job.ID, "cancel", now) },
		func() error { return dead.Abandon(ctx, job, now) },
		func() error { _, _, _, e := dead.SyncCache(ctx, job, now); return e },
		func() error {
			_, e := dead.Complete(ctx, job, nil, subscriptions.Quota{}, subscriptions.Cache{}, now)
			return e
		},
		func() error { _, e := dead.Now(ctx, now); return e },
		func() error { _, _, e := dead.GetResource(ctx, actor, "panel-a", now); return e },
		func() error {
			_, e := dead.PutResource(ctx, actor, resourceExample(), resourceSecret("https://panel.example.invalid"), "", "create-resource", now)
			return e
		},
		func() error { _, _, e := dead.ResourceClient(ctx, job, false, now); return e },
		func() error { _, e := dead.GetShares(ctx, actor, source.ID, now); return e },
		func() error { _, e := dead.SetShares(ctx, actor, source.ID, 1, Shares{}, "share", now); return e },
		func() error {
			_, e := dead.ReviewSnapshot(ctx, actor, Review{SourceID: source.ID, SourceRevision: 1, Candidate: "candidate-a"}, "review", now)
			return e
		},
		func() error { _, e := dead.ListSources(ctx, actor, source.Owner, "", now); return e },
		func() error { _, e := dead.GetSnapshot(ctx, actor, source.ID, "", now); return e },
		func() error {
			view, e := dead.GetJob(ctx, actor, "job-a", now)
			if view != (JobView{}) {
				t.Fatal("failed job read exposed metadata")
			}
			return e
		},
		func() error {
			e := dead.ConsumeAdminProof(ctx, actor, identity.Proof{Thumbprint: identity.Hash([]byte("synthetic-thumb")), Claims: identity.ProofClaims{Jti: "synthetic-proof-identifier"}}, now)
			return e
		},
		func() error { _, e := (&Worker{Store: dead}).ProcessOne(ctx); return e },
	} {
		if e := call(); !errors.Is(e, ErrUnavailable) {
			t.Fatal("unavailable durable store acknowledged operation")
		}
	}
}

func TestSQLCancellationAtOutboxCommitRollsBackSnapshotAndHead(t *testing.T) {
	testInterruptedOutbox(t, false)
}

func TestSQLWorkerConnectionLossAtOutboxReplaysSameJobExactlyOnce(t *testing.T) {
	testInterruptedOutbox(t, true)
}

const outboxTestInput = "http://proxy.example.invalid:443"

func blockCatalogOutbox(t *testing.T) (*sql.Tx, int) {
	t.Helper()
	block, err := fixtureOwner.Begin()
	if err != nil {
		t.Fatal("outbox blocker unavailable")
	}
	t.Cleanup(func() { _ = block.Rollback() })
	var pid int
	if err = block.QueryRow(`SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatal("outbox blocker unavailable")
	}
	if _, err = block.Exec(`LOCK TABLE catalog_outbox IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal("outbox lock unavailable")
	}
	return block, pid
}

func testInterruptedOutbox(t *testing.T, loseConnection bool) {
	t.Helper()
	api, worker, actor, now := databaseFixture(t)
	source := mustSource(t, api, actor, sourceExample(now), "create", now)
	job, profiles := manualWork(t, api, worker, actor, source, "import", outboxTestInput, now)
	// Pin the disposable worker pool to a single session. Never signal a PID
	// selected by role or query alone, even in this isolated loopback database.
	defer fixtureWorker.SetMaxIdleConns(2) // Restore the database/sql default after raising max open.
	defer fixtureWorker.SetMaxOpenConns(fixtureWorker.Stats().MaxOpenConnections)
	fixtureWorker.SetMaxOpenConns(1)
	var workerPID int
	if err := fixtureWorker.QueryRow(`SELECT pg_backend_pid()`).Scan(&workerPID); err != nil {
		t.Fatal("worker session unavailable")
	}
	block, blockerPID := blockCatalogOutbox(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, e := worker.Complete(ctx, job, profiles, subscriptions.Quota{}, subscriptions.Cache{}, now)
		done <- e
	}()
	deadline := time.Now().Add(8 * time.Second)
	var e error
	waiting := false
	for time.Now().Before(deadline) {
		e = fixtureOwner.QueryRow(`SELECT CASE WHEN $3::boolean THEN pg_terminate_backend(pid) ELSE true END
			FROM pg_stat_activity WHERE datname=current_database() AND pid=$1 AND usename='syn443_source_worker'
			AND wait_event_type='Lock' AND $2::int=ANY(pg_blocking_pids(pid))
			AND query LIKE '%INSERT INTO catalog_outbox%'`, workerPID, blockerPID, loseConnection).Scan(&waiting)
		if e == nil && waiting {
			break
		}
		if e != sql.ErrNoRows {
			t.Fatal("could not interrupt the blocked worker session")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !waiting {
		cancel()
		block.Rollback()
		<-done
		t.Fatal("transaction never reached blocked outbox write")
	}
	if !loseConnection {
		cancel()
	}
	select {
	case e = <-done:
		if !errors.Is(e, ErrUnavailable) {
			t.Fatal("failed outbox write acknowledged")
		}
	case <-time.After(8 * time.Second):
		block.Rollback()
		t.Fatal("interrupted SQL write did not return")
	}
	block.Rollback()
	assertOutboxRollback(t, api, actor, source, job, now)
	if !loseConnection {
		return
	}
	var replacementPID int
	if e = fixtureWorker.QueryRow(`SELECT pg_backend_pid()`).Scan(&replacementPID); e != nil || replacementPID == workerPID {
		t.Fatal("worker did not reconnect")
	}
	assertOutboxRecovery(t, api, worker, actor, source, job, now)
}

func assertOutboxRollback(t *testing.T, api *Store, actor Actor, source Source, job Job, now time.Time) {
	t.Helper()
	read, e := api.GetSource(context.Background(), actor, source.ID, now)
	if e != nil || read.ActiveSnapshot != "" {
		t.Fatal("partially committed active head")
	}
	var count int
	if e = fixtureOwner.QueryRow(`SELECT count(*) FROM catalog_snapshots`).Scan(&count); e != nil || count != 0 {
		t.Fatal("partial immutable snapshot survived rollback")
	}
	if e = fixtureOwner.QueryRow(`SELECT count(*) FROM catalog_outbox`).Scan(&count); e != nil || count != 0 {
		t.Fatal("partial outbox event survived rollback")
	}
	e = fixtureOwner.QueryRow(`SELECT count(*) FROM catalog_jobs WHERE id=$1 AND phase='running' AND attempts=1
		AND lease=$2 AND lease_until=$3 AND deadline=$4 AND payload IS NOT NULL`,
		job.ID, job.Lease, job.LeaseUntil, job.Deadline).Scan(&count)
	if e != nil || count != 1 || job.LeaseUntil != now.Add(time.Minute).Unix() {
		t.Fatal("interrupted write did not preserve the original claim and retry input")
	}
}

func assertOutboxRecovery(t *testing.T, api, worker *Store, actor Actor, source Source, job Job, now time.Time) {
	t.Helper()
	ctx := context.Background()
	input, salt, _, payload, err := worker.JobInput(ctx, job, now)
	if err != nil || string(payload) != outboxTestInput {
		t.Fatal("original job input not recoverable")
	}
	profiles, err := subscriptions.Import(input.ID, salt, input.Format, payload)
	if err != nil {
		t.Fatal("recovered input unreadable")
	}
	// No graceful release or manual repair. A new worker must recover the
	// persisted input at the original lease boundary, not a second earlier.
	at := time.Unix(job.LeaseUntil, 0).UTC().Add(-time.Second)
	replacement := Worker{Store: worker, Clock: func() time.Time { return at }}
	if early, err := replacement.ProcessOne(ctx); err != nil || early.ID != "" {
		t.Fatal("worker reclaimed a live lease")
	}
	at = at.Add(time.Second)
	next, err := replacement.ProcessOne(ctx)
	if err != nil || next.ID != job.ID || next.Phase != "succeeded" || next.Attempts != 2 ||
		next.Lease == "" || next.Lease == job.Lease || next.Deadline != job.Deadline {
		t.Fatal("worker failed to recover the original job at lease expiry")
	}
	if _, err = worker.Complete(ctx, job, profiles, subscriptions.Quota{}, subscriptions.Cache{}, at); !errors.Is(err, ErrStale) {
		t.Fatal("late completion overwrote the recovered job")
	}
	replay, err := api.Queue(ctx, actor, source.ID, source.Revision, "import", []byte(outboxTestInput), at)
	if err != nil || replay.ID != job.ID || replay.Phase != "succeeded" {
		t.Fatal("lost response replay failed to return the recovered receipt")
	}
	if _, err = api.Queue(ctx, actor, source.ID, source.Revision, "import", []byte(outboxTestInput+"1"), at); !errors.Is(err, ErrConflict) {
		t.Fatal("replayed request accepted different input")
	}
	read, err := api.GetSource(ctx, actor, source.ID, at)
	if err != nil || read.State != "active" || read.ActiveSnapshot == "" {
		t.Fatal("recovered head not active")
	}
	var oneJob, oneSnapshot, oneEvent bool
	err = fixtureOwner.QueryRow(`SELECT
		(SELECT count(*)=1 AND bool_and(id=$1 AND source_id=$2 AND phase='succeeded' AND attempts=2
			AND lease='' AND lease_until=0 AND payload IS NULL) FROM catalog_jobs),
		(SELECT count(*)=1 AND bool_and(id=$3 AND source_id=$2 AND state='active') FROM catalog_snapshots),
		(SELECT count(*)=1 AND bool_and(snapshot_id=$3 AND source_id=$2 AND kind='source.active') FROM catalog_outbox)`,
		job.ID, source.ID, read.ActiveSnapshot).Scan(&oneJob, &oneSnapshot, &oneEvent)
	if err != nil || !oneJob || !oneSnapshot || !oneEvent {
		t.Fatal("expected one retired job, one active snapshot and one matching outbox event")
	}
	if duplicate, err := replacement.ProcessOne(ctx); err != nil || duplicate.ID != "" {
		t.Fatal("replayed work became claimable again")
	}
}
