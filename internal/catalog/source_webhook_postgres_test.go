//go:build postgres

package catalog

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const callbackPGURL = "https://callback.example.invalid/synthetic-source"

type callbackPG struct {
	api, worker *Store
	actor       Actor
	now         time.Time
	source      Source
	binding     sourceWebhookBinding
	key         ed25519.PrivateKey
}

func newCallbackPG(t *testing.T) callbackPG {
	t.Helper()
	api, worker, actor, now := databaseFixture(t)
	source := sourceExample(now)
	source.Mode = "server"
	credential, err := json.Marshal(FetchCredential{URL: callbackPGURL})
	if err != nil {
		t.Fatal("synthetic credential")
	}
	source, err = api.PutSource(t.Context(), actor, source, SecretPatch{Operation: "replace", Value: credential}, "create", now)
	if err != nil {
		t.Fatal("create server source", err)
	}
	binding, key := callbackTestKey(t, source.ID)
	binding.Owner, binding.Revision = source.Owner, source.Revision
	return callbackPG{api, worker, actor, now, source, binding, key}
}

// Use the public constructor for live-clock requests. Boundary cases control
// only the HTTP clock and advance the actual database floor independently.
func (f callbackPG) handler(t *testing.T, at time.Time) http.Handler {
	t.Helper()
	config := []byte(callbackTestConfig(callbackTestAudience, f.binding))
	var h http.Handler
	var err error
	if at.IsZero() {
		h, err = f.worker.NewSourceWebhook(config)
	} else {
		h, err = newSourceWebhook(config, func() time.Time { return at }, f.worker.queueSourceWebhook)
	}
	if err != nil || h == nil {
		t.Fatal("construct source callback", err)
	}
	return h
}

func (f callbackPG) event(at time.Time, serial byte) sourceWebhookEvent {
	event := callbackTestEvent(f.binding)
	event.IssuedAt = at.Unix()
	event.Nonce = base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{serial}, 16))
	return event
}

func (f callbackPG) post(h http.Handler, body string) int {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, callbackTestRequest(f.key, body))
	if w.Body.Len() != 0 || w.Header().Get("Cache-Control") != "no-store" {
		return 0
	}
	return w.Code
}

func (f callbackPG) expect(t *testing.T, at time.Time, body string, want int) {
	t.Helper()
	if got := f.post(f.handler(t, at), body); got != want {
		t.Fatalf("signed callback status %d, want %d", got, want)
	}
}

func (f callbackPG) clock(t *testing.T, at time.Time) {
	t.Helper()
	if observed, err := f.worker.Now(t.Context(), at); err != nil || !observed.Equal(at) {
		t.Fatal("advance fixture catalog clock", err)
	}
}

func (f callbackPG) checkRows(t *testing.T, jobs, receipts int, next int64) {
	t.Helper()
	var gotJobs, gotReceipts int
	var scheduled int64
	var published bool
	err := fixtureOwner.QueryRowContext(t.Context(), `SELECT
		(SELECT count(*) FROM catalog_jobs),
		(SELECT count(*) FROM catalog_audit WHERE action='source.webhook'),
		next_sync, active_snapshot IS NOT NULL OR candidate_snapshot IS NOT NULL OR
		EXISTS(SELECT FROM catalog_outbox) OR EXISTS(SELECT FROM catalog_snapshots)
		FROM catalog_sources WHERE id=$1`, f.source.ID).Scan(&gotJobs, &gotReceipts, &scheduled, &published)
	if err != nil || gotJobs != jobs || gotReceipts != receipts || scheduled != next || published {
		t.Fatal("unexpected job, receipt, schedule or publication", err)
	}
}

// PostgreSQL can queue later writers behind the first tuple waiter. Follow
// only actual lock chains rooted at our transaction, including these peers.
func waitForCallbackLocks(ctx context.Context, blocker, workers, admins int) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	for {
		var gotWorkers, gotAdmins int
		err := fixtureOwner.QueryRowContext(ctx, `WITH RECURSIVE waits AS (
			SELECT pid,usename,pg_blocking_pids(pid) AS blockers FROM pg_stat_activity
			WHERE datname=current_database() AND wait_event_type='Lock'
			AND usename IN ('syn443_source_worker','syn443_control_api')
		), blocked(pid) AS (
			SELECT $1::integer UNION SELECT w.pid FROM waits w JOIN blocked b ON b.pid=ANY(w.blockers)
		)
		SELECT count(*) FILTER (WHERE usename='syn443_source_worker'),
		       count(*) FILTER (WHERE usename='syn443_control_api')
		FROM waits JOIN blocked USING(pid)`, blocker).Scan(&gotWorkers, &gotAdmins)
		if err != nil || gotWorkers == workers && gotAdmins == admins {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tick.C:
		}
	}
}

func TestSQLSourceWebhook(t *testing.T) {
	t.Run("queuedFetchAndReplay", func(t *testing.T) {
		f := newCallbackPG(t)
		ctx := t.Context()
		event := f.event(f.now, 1)
		body := callbackTestBody(event)
		f.expect(t, time.Time{}, body, http.StatusAccepted)

		var id, request, digest, persisted string
		var created int64
		err := fixtureOwner.QueryRowContext(ctx, `SELECT j.id,j.request_id,j.body_hash,j.created_at,
			to_jsonb(j)::text || to_jsonb(a)::text || to_jsonb(s)::text
			FROM catalog_jobs j JOIN catalog_sources s ON s.id=j.source_id
			JOIN catalog_audit a ON a.request_id=j.request_id AND a.target=s.id
			WHERE j.actor='source-webhook' AND j.kind='fetch' AND j.phase='queued' AND j.payload IS NULL
			AND j.source_id=$1 AND j.source_revision=$2 AND j.attempts=0 AND j.not_before=j.created_at
			AND j.deadline=j.created_at+900 AND j.updated_at=j.created_at AND s.last_sync=0
			AND a.actor='' AND a.service_actor='syn443_source_worker' AND a.action='source.webhook'
			AND a.observed_at=j.created_at AND a.outcome='queued'`, f.source.ID, f.source.Revision).
			Scan(&id, &request, &digest, &created, &persisted)
		if err != nil || id == "" || created < event.IssuedAt ||
			request != f.worker.hash([]byte("catalog/source-event/id/v1\x00"), []byte(f.source.ID), []byte{0}, []byte(event.Nonce)) ||
			digest != f.worker.hash([]byte("catalog/source-event/content/v1\x00"), []byte(body)) {
			t.Fatal("missing or unbound worker receipt", err)
		}
		signature := callbackTestRequest(f.key, body).Header.Get(callbackTestSignature)
		for _, raw := range []string{body, event.Nonce, signature, callbackPGURL,
			string(bytes.Repeat([]byte{1}, 16)), string(ed25519.Sign(f.key, []byte(body)))} {
			if strings.Contains(persisted, raw) || strings.Contains(persisted, hex.EncodeToString([]byte(raw))) {
				t.Fatal("callback or credential material retained in a durable row")
			}
		}
		next := nextSourceSync(f.source, created)
		f.checkRows(t, 1, 1, next)

		// Different handler and later catalog clock. Neither duplicate nor
		// conflict can move the periodic schedule or add a new receipt.
		at := time.Unix(created+10, 0)
		f.clock(t, at)
		f.expect(t, time.Time{}, body, http.StatusAccepted)
		f.expect(t, time.Time{}, body+" ", http.StatusConflict)
		f.expect(t, time.Time{}, callbackTestBody(f.event(f.now, 2)), http.StatusConflict)
		f.checkRows(t, 1, 1, next)

		// Stop at the same input boundary as ProcessOne, before provider I/O.
		job, err := f.worker.Claim(ctx, at)
		if err != nil || job.ID != id || job.Kind != "fetch" || job.SourceRevision != f.source.Revision || job.Attempts != 1 {
			t.Fatal("worker could not claim the original fetch", err)
		}
		source, _, secret, payload, err := f.worker.JobInput(ctx, job, at)
		defer clear(secret)
		credential, decodeErr := ReadFetchCredential(secret)
		if err != nil || decodeErr != nil || credential.URL != callbackPGURL || source.ID != f.source.ID ||
			source.Mode != "server" || len(payload) != 0 {
			t.Fatal("worker input did not come from the stored source")
		}
		f.expect(t, time.Time{}, callbackTestBody(f.event(f.now, 3)), http.StatusConflict)
		if err = f.api.Cancel(ctx, f.actor, id, "cancel", at); err != nil {
			t.Fatal("cancel running callback", err)
		}
		f.expect(t, time.Time{}, body, http.StatusAccepted)
		f.expect(t, time.Time{}, body+" ", http.StatusConflict)
		f.checkRows(t, 1, 1, next)
		if again, err := f.worker.Claim(ctx, at); err != nil || again.ID != "" {
			t.Fatal("replay revived cancelled fetch", err)
		}
	})

	t.Run("currentSourceOnly", func(t *testing.T) {
		f := newCallbackPG(t)
		deny := func(target callbackPG) {
			t.Helper()
			target.expect(t, time.Time{}, callbackTestBody(target.event(f.now, 1)), http.StatusNotFound)
			f.checkRows(t, 0, 0, f.source.NextSync)
		}
		wrong := f
		wrong.worker = f.api
		deny(wrong)
		wrong = f
		wrong.binding.Owner = "another-owner"
		deny(wrong)
		wrong = f
		wrong.binding.MinIntervalSeconds = f.source.RefreshSeconds + 1
		deny(wrong)
		wrong = f
		wrong.binding.SourceID = "missing-source"
		deny(wrong)
		manual := sourceExample(f.now)
		manual.ID = "manual-source"
		manual = mustSource(t, f.api, f.actor, manual, "manual", f.now)
		wrong.binding.SourceID, wrong.binding.Revision = manual.ID, manual.Revision
		deny(wrong)

		for _, state := range []string{"revoked", "expired", "quota_exhausted", "allowed"} {
			if _, err := fixtureOwner.ExecContext(t.Context(), `UPDATE catalog_sources SET access_state=$2 WHERE id=$1`,
				f.source.ID, state); err != nil {
				t.Fatal("set provider state", err)
			}
			if state != "allowed" {
				deny(f)
			}
		}
		f.source.Name = "Edited source"
		f.source = mustSource(t, f.api, f.actor, f.source, "revise", f.now)
		deny(f) // The signature and binding still agree on the old revision.
		f.source.Enabled = false
		impact := mustSourceImpact(t, f.api, f.actor, f.source.ID, f.now)
		f.source = mustRetireSource(t, f.api, f.actor, f.source, impact, "retire", f.now)
		f.binding.Revision = f.source.Revision
		deny(f)
	})

	t.Run("catalogClockAndInterval", func(t *testing.T) {
		f := newCallbackPG(t)
		at := f.now.Add(30 * time.Minute)
		// Start at age 90. Advance the catalog floor only once PostgreSQL
		// confirms that the verified callback is waiting for this source.
		arrival := at.Add(-time.Second)
		f.clock(t, arrival)
		h := f.handler(t, arrival)
		body := callbackTestBody(f.event(at.Add(-91*time.Second), 1))
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()
		gate, err := fixtureOwner.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal("source lock", err)
		}
		defer gate.Rollback()
		var blocker int
		if err = gate.QueryRowContext(ctx, `SELECT pg_backend_pid() FROM catalog_sources WHERE id=$1 FOR UPDATE`,
			f.source.ID).Scan(&blocker); err != nil {
			t.Fatal("lock callback source", err)
		}
		done := make(chan int, 1)
		go func() { done <- f.post(h, body) }()
		if err = waitForCallbackLocks(ctx, blocker, 1, 0); err == nil {
			_, err = f.worker.Now(ctx, at)
		}
		unlockErr := gate.Rollback()
		if code := <-done; err != nil || unlockErr != nil || code != http.StatusNotFound {
			t.Fatalf("source lock expiry, status %d, wait %v, release %v", code, err, unlockErr)
		}
		f.checkRows(t, 0, 0, f.source.NextSync)
		f.expect(t, at, callbackTestBody(f.event(at.Add(-90*time.Second), 2)), http.StatusAccepted)
		next := nextSourceSync(f.source, at.Unix())
		f.checkRows(t, 1, 1, next)
		var id string
		if err := fixtureOwner.QueryRowContext(t.Context(), `SELECT id FROM catalog_jobs`).Scan(&id); err != nil ||
			f.api.Cancel(t.Context(), f.actor, id, "cancel", at) != nil {
			t.Fatal("cancel first dispatch")
		}
		early := callbackTestBody(f.event(at.Add(59*time.Second), 3))
		at = at.Add(60 * time.Second)
		f.clock(t, at)
		f.expect(t, at, early, http.StatusTooManyRequests)
		f.checkRows(t, 1, 1, next)
		f.expect(t, at, callbackTestBody(f.event(at, 4)), http.StatusAccepted)
		next = nextSourceSync(f.source, at.Unix())
		f.checkRows(t, 2, 2, next)
		if _, err := fixtureOwner.ExecContext(t.Context(), `UPDATE catalog_jobs SET phase='cancelled' WHERE phase='queued'`); err != nil {
			t.Fatal("close second dispatch", err)
		}
		// A later source sync is also a floor, independent of job history.
		if _, err := fixtureOwner.ExecContext(t.Context(), `UPDATE catalog_sources SET last_sync=$2 WHERE id=$1`,
			f.source.ID, at.Unix()+1); err != nil {
			t.Fatal("set last sync", err)
		}
		at = at.Add(60 * time.Second)
		f.clock(t, at)
		f.expect(t, at, callbackTestBody(f.event(at, 5)), http.StatusTooManyRequests)
		at = time.Unix(f.source.ValidUntil, 0)
		f.clock(t, at)
		f.expect(t, at, callbackTestBody(f.event(at, 6)), http.StatusNotFound)
		f.checkRows(t, 2, 2, next)
	})

	t.Run("clockRowExpiry", func(t *testing.T) {
		f := newCallbackPG(t)
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()
		arrival := f.now.Add(30 * time.Minute)
		f.clock(t, arrival)
		var second atomic.Int64
		second.Store(arrival.Unix())
		clock := func() time.Time { return time.Unix(second.Load(), 0) }
		config := []byte(callbackTestConfig(callbackTestAudience, f.binding))
		h, err := newSourceWebhook(config, clock, func(ctx context.Context, b sourceWebhookBinding, e sourceWebhookEvent, body []byte) error {
			return f.worker.queueSourceWebhookAt(ctx, b, e, body, clock)
		})
		if err != nil {
			t.Fatal("construct callback with controlled clock", err)
		}
		gate, err := fixtureOwner.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal("clock lock", err)
		}
		defer gate.Rollback()
		var blocker int
		if err = gate.QueryRowContext(ctx, `SELECT pg_backend_pid() FROM catalog_clock WHERE id=true FOR UPDATE`).Scan(&blocker); err != nil {
			t.Fatal("lock catalog clock", err)
		}
		// The source lock and first time sample have already succeeded when
		// the UPDATE waits. Leave the DB floor unchanged and age only the
		// worker clock, so a pre-lock sample alone would accept this event.
		body := callbackTestBody(f.event(arrival.Add(-90*time.Second), 1))
		done := make(chan int, 1)
		go func() { done <- f.post(h, body) }()
		if err = waitForCallbackLocks(ctx, blocker, 1, 0); err == nil {
			second.Add(1)
		}
		unlockErr := gate.Rollback()
		if code := <-done; err != nil || unlockErr != nil || code != http.StatusNotFound {
			t.Fatalf("clock lock expiry, status %d, wait %v, release %v", code, err, unlockErr)
		}
		f.checkRows(t, 0, 0, f.source.NextSync)
		var floor int64
		if err = fixtureOwner.QueryRowContext(ctx, `SELECT second FROM catalog_clock WHERE id=true`).Scan(&floor); err != nil ||
			floor != arrival.Unix() {
			t.Fatal("rejected callback committed a clock change", err)
		}
		// The rejected transaction must leave the nonce available.
		if status := f.post(h, callbackTestBody(f.event(clock(), 1))); status != http.StatusAccepted {
			t.Fatalf("fresh callback after clock rollback, status %d", status)
		}
		f.checkRows(t, 1, 1, nextSourceSync(f.source, second.Load()))
	})

	t.Run("tiedJobCreationTimes", func(t *testing.T) {
		f := newCallbackPG(t)
		at := f.now.Add(30 * time.Minute)
		f.clock(t, at)
		// A cancellation, then a second job in the same second. The job
		// with the smaller opaque ID was cancelled 59 seconds later.
		_, err := fixtureOwner.ExecContext(t.Context(), `INSERT INTO catalog_jobs
			(id,source_id,source_revision,kind,request_id,actor,body_hash,phase,not_before,deadline,created_at,updated_at)
			VALUES ('z',$1,$2,'fetch','older',$3,'prior','cancelled',$4,$5,$4,$4),
			       ('a',$1,$2,'fetch','newer',$3,'prior','cancelled',$4,$5,$4,$6)`,
			f.source.ID, f.source.Revision, f.actor.ID, at.Unix()-60, at.Unix()+840, at.Unix()-1)
		if err != nil {
			t.Fatal("create tied records", err)
		}
		f.expect(t, at, callbackTestBody(f.event(at, 1)), http.StatusTooManyRequests)
		f.checkRows(t, 2, 0, f.source.NextSync)
		at = at.Add(59 * time.Second)
		f.clock(t, at)
		f.expect(t, at, callbackTestBody(f.event(at, 2)), http.StatusAccepted)
		f.checkRows(t, 3, 1, nextSourceSync(f.source, at.Unix()))
	})

	t.Run("concurrentProducers", func(t *testing.T) {
		f := newCallbackPG(t)
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()
		at := f.now.Add(30 * time.Minute)
		f.clock(t, at)
		body := callbackTestBody(f.event(at, 1))
		first, second := f.handler(t, at), f.handler(t, at)
		// Hold the same source lock taken by each producer. Schedule must
		// skip it. On release two independent replicas and the API compete.
		gate, err := fixtureOwner.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal("source lock", err)
		}
		defer gate.Rollback()
		var blocker int
		if err = gate.QueryRowContext(ctx, `SELECT pg_backend_pid() FROM catalog_sources WHERE id=$1 FOR UPDATE`,
			f.source.ID).Scan(&blocker); err != nil {
			t.Fatal("lock source", err)
		}
		status := make(chan int, 2)
		manual := make(chan error, 1)
		go func() { status <- f.post(first, body) }()
		go func() { status <- f.post(second, body) }()
		go func() {
			_, err := f.api.Queue(ctx, f.actor, f.source.ID, f.source.Revision, "manual", nil, at)
			manual <- err
		}()
		waitErr := waitForCallbackLocks(ctx, blocker, 2, 1)
		count, scheduleErr := f.worker.Schedule(ctx, at)
		unlockErr := gate.Rollback()
		a, b, manualErr := <-status, <-status, <-manual
		if waitErr != nil {
			t.Fatal("two worker replicas and one manual writer did not contend on the source", waitErr)
		}
		if scheduleErr != nil || unlockErr != nil || count != 0 {
			t.Fatal("scheduler did not skip locked source", scheduleErr, unlockErr)
		}
		var id, actor string
		if err = fixtureOwner.QueryRowContext(ctx, `SELECT id,actor FROM catalog_jobs
			WHERE source_id=$1 AND phase='queued' AND kind='fetch'`, f.source.ID).Scan(&id, &actor); err != nil {
			t.Fatal("missing winning fetch", err)
		}
		receipts, next := 0, f.source.NextSync
		switch actor {
		case "source-webhook":
			if a != http.StatusAccepted || b != http.StatusAccepted || manualErr != ErrConflict {
				t.Fatal("duplicate receipts or manual conflict not honored")
			}
			receipts, next = 1, nextSourceSync(f.source, at.Unix())
		case f.actor.ID:
			if a != http.StatusConflict || b != http.StatusConflict || manualErr != nil {
				t.Fatal("manual job was not respected")
			}
		default:
			t.Fatal("unexpected queue producer")
		}
		if n, err := f.worker.Schedule(ctx, at); err != nil || n != 0 {
			t.Fatal("scheduler duplicated active work", err)
		}
		f.checkRows(t, 1, receipts, next)
		if err = f.api.Cancel(ctx, f.actor, id, "cancel", at); err != nil {
			t.Fatal("cancel winning fetch", err)
		}

		// Normal scheduling must resume and own its full interval.
		at = at.Add(70 * time.Minute)
		f.clock(t, at)
		if n, err := f.worker.Schedule(ctx, at); err != nil || n != 1 {
			t.Fatal("periodic schedule did not resume", err)
		}
		f.expect(t, at, callbackTestBody(f.event(at, 2)), http.StatusConflict)
		if _, err := f.api.Queue(ctx, f.actor, f.source.ID, f.source.Revision, "later", nil, at); err != ErrConflict {
			t.Fatal("manual queue replaced scheduled work")
		}
		f.checkRows(t, 2, receipts, nextSourceSync(f.source, at.Unix()))
		job, err := f.worker.Claim(ctx, at)
		if err != nil || job.ID == "" || job.SourceID != f.source.ID || job.Kind != "fetch" ||
			f.api.Cancel(ctx, f.actor, job.ID, "stop-scheduled", at) != nil {
			t.Fatal("scheduled work could not be claimed and cancelled")
		}
		if _, err = f.api.Queue(ctx, f.actor, f.source.ID, f.source.Revision, "later", nil, at); err != nil {
			t.Fatal("manual queue did not resume", err)
		}
		f.expect(t, at, callbackTestBody(f.event(at, 3)), http.StatusConflict)
		f.checkRows(t, 3, receipts, nextSourceSync(f.source, at.Unix()))
	})
}
