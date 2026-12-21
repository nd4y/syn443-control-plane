//go:build postgres

package catalog

import (
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestSQLProviderDenialRetiresPendingReview(t *testing.T) {
	for _, tc := range []struct {
		name, reason string
		status       int
	}{
		{"revoked", "subscription_access_revoked", 410},
		{"expired", "subscription_expired", 200},
		{"expired-during-empty", "subscription_expired", 200},
		{"expired-during-no-content", "subscription_expired", 204},
		{"expired-during-html", "subscription_expired", 200},
		{"quota_exhausted", "quota_exhausted", 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			api, store, actor, now := databaseFixture(t)
			ctx := t.Context()
			type response struct {
				code        int
				body, quota string
				noCache     bool
			}
			var next atomic.Pointer[response]
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				reply := next.Load()
				if reply.noCache && (r.Header.Get("If-None-Match") != "" || r.Header.Get("If-Modified-Since") != "") {
					t.Error("a denied snapshot supplied validators")
				}
				if reply.quota != "" {
					w.Header().Set("Subscription-Userinfo", reply.quota)
				}
				w.Header().Set("ETag", `"fixture"`)
				w.WriteHeader(reply.code)
				if reply.body != "" {
					_, _ = fmt.Fprint(w, reply.body)
				}
			}))
			t.Cleanup(server.Close)
			ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
			credential, err := json.Marshal(FetchCredential{URL: server.URL, RootCA: string(ca), AllowedNetworks: []string{"127.0.0.1/32"}})
			if err != nil {
				t.Fatal(err)
			}
			source := sourceExample(now)
			source.Mode = "server"
			source, err = api.PutSource(ctx, actor, source, SecretPatch{Operation: "replace", Value: credential}, "create", now)
			if err != nil {
				t.Fatal(err)
			}
			// Advance once between the worker's claim and completion clocks.
			var elapsed time.Duration
			worker := Worker{Store: store, FixtureLoopback: true, Clock: func() time.Time {
				at := now
				now = now.Add(elapsed)
				elapsed = 0
				return at
			}}
			read := func() Source {
				t.Helper()
				got, err := api.GetSource(ctx, actor, source.ID, now)
				if err != nil {
					t.Fatal(err)
				}
				return got
			}
			refresh := func(key string, body response, reason string) Source {
				t.Helper()
				next.Store(&body)
				queued, err := api.Queue(ctx, actor, source.ID, source.Revision, key, nil, now)
				if err != nil {
					t.Fatal(err)
				}
				job, err := worker.ProcessOne(ctx)
				if err != nil || job.ID != queued.ID {
					t.Fatal(key, "worker did not finish the requested refresh", err)
				}
				receipt, err := api.GetJob(ctx, actor, job.ID, now)
				if err != nil || receipt.Job.SourceID != source.ID || receipt.Job.SourceRevision != source.Revision ||
					receipt.Job.Phase != job.Phase || receipt.LeaseExpiresAt != 0 {
					t.Fatal(key, "invalid terminal receipt", err)
				}
				if reason != "" {
					history, err := api.ListJobs(ctx, actor, source.ID, "", now)
					matches := 0
					for _, event := range history.Jobs {
						if event.Job.ID == job.ID && event.Job.Reason == reason && event.Job.Phase == "failed" && event.NextAttemptAt == 0 {
							matches++
						}
					}
					if err != nil || matches != 1 {
						t.Fatal("missing terminal failure in source history", err)
					}
					if job.Phase != "failed" || job.Reason != reason || receipt.Job.Reason != reason {
						t.Fatal(key, "wrong failure", job.Phase, job.Reason)
					}
				} else if job.Phase != "succeeded" {
					t.Fatal(key, "missing successful import")
				}
				return read()
			}
			snapshot := func(id string) SnapshotView {
				t.Helper()
				view, err := api.GetSnapshot(ctx, actor, source.ID, id, now)
				if err != nil || view.Snapshot.ID != id || len(view.Profiles) == 0 {
					t.Fatal("missing immutable snapshot", err)
				}
				return view
			}
			reader := *store
			reader.DB = fixturePublisher
			selection := func(s Source, allowed bool) *PreparedSelection {
				t.Helper()
				view := snapshot(s.ActiveSnapshot)
				refs := []ProfileReference{{source.ID, view.Profiles[0].ID}}
				prepared, err := reader.PrepareSelection(ctx, SelectionTarget{source.Owner, "device-a"}, refs, "wifi", now.Add(time.Hour).Unix(), now)
				if allowed {
					if err != nil || prepared == nil || lockSelection(t, prepared, now) != nil {
						t.Fatal("working source could not reach signer", err)
					}
				} else if !errors.Is(err, ErrDenied) || prepared != nil {
					t.Fatal("blocked source remained eligible", err)
				}
				return prepared
			}
			profiles := func(count int) string {
				var names []string
				for i := 0; i < count; i++ {
					names = append(names, fmt.Sprintf("http://node-%d.example.invalid:443", i))
				}
				return strings.Join(names, "\n")
			}
			quota := fmt.Sprintf("upload=0;download=9;total=10;expire=%d", now.Add(90*time.Second).Unix())
			if tc.name == "expired-during-no-content" {
				// Only the recovery candidate will have a recorded expiry.
				quota = "upload=0;download=9;total=10"
			}
			first := refresh("original", response{200, profiles(10), quota, false}, "")
			head := refresh("exact-twenty", response{200, profiles(8), quota, false}, "")
			if head.ActiveSnapshot == first.ActiveSnapshot || head.State != "active" || snapshot(head.ActiveSnapshot).Snapshot.Count != 8 {
				t.Fatal("exactly twenty percent needs no review")
			}
			pending := refresh("over-twenty", response{200, profiles(6), quota, false}, "")
			candidate := snapshot(pending.CandidateSnapshot).Snapshot
			if pending.ActiveSnapshot != head.ActiveSnapshot || pending.State != "quarantined" ||
				candidate.State != "quarantined" || candidate.Reason != "excessive_removal" {
				t.Fatal("two removals out of eight were not isolated")
			}
			review := Review{source.ID, source.Revision, candidate.ID, candidate.Hash, head.ActiveSnapshot, true}
			if tc.name == "expired" {
				// A 304 describes the approved head, not the pending candidate.
				got := refresh("pending-counters", response{304, "", "upload=0;download=2;total=10", false}, "subscription_invalid")
				if got.State != "quarantined" || got.AccessState != "allowed" ||
					got.ActiveSnapshot != head.ActiveSnapshot || got.CandidateSnapshot != candidate.ID {
					t.Fatal("a conditional response discarded a pending review before expiry")
				}
				selection(got, true)
			}
			for _, status := range []int{401, 403} {
				failed := refresh(fmt.Sprintf("auth-%d", status), response{code: status}, "subscription_access_denied")
				if failed.State != "quarantined" || failed.AccessState != "allowed" ||
					failed.ActiveSnapshot != head.ActiveSnapshot || failed.CandidateSnapshot != candidate.ID {
					t.Fatal("credential rejection changed an approved head or pending review")
				}
				selection(failed, true)
			}
			if tc.name == "expired-during-html" {
				for _, probe := range []struct{ key, header string }{
					{"future", quota},
					{"ambiguous", fmt.Sprintf("upload=0;download=9;total=10;expire=%d;expire=1", now.Add(time.Second).Unix())},
				} {
					elapsed = 2 * time.Second
					failed := refresh(probe.key, response{200, "<html>invalid</html>", probe.header, false}, "subscription_invalid")
					if failed.State != "quarantined" || failed.AccessState != "allowed" ||
						failed.ActiveSnapshot != head.ActiveSnapshot || failed.CandidateSnapshot != candidate.ID {
						t.Fatal("unconfirmed expiry changed the approved head or pending review")
					}
					selection(failed, true)
				}
			}
			held := selection(pending, true)
			denial := response{code: tc.status}
			wantState := tc.name
			switch tc.name {
			case "expired":
				denial.quota = fmt.Sprintf("upload=0;download=9;total=10;expire=%d", now.Unix())
				denial.body = "<html>expired</html>"
			case "expired-during-empty", "expired-during-no-content", "expired-during-html":
				wantState = "expired"
				denial.quota = fmt.Sprintf("upload=0;download=9;total=10;expire=%d", now.Add(time.Second).Unix())
				elapsed = 2 * time.Second
				if tc.name == "expired-during-html" {
					denial.body = "<html>invalid</html>"
				}
			case "quota_exhausted":
				denial.quota = "upload=1;download=9;total=10"
				denial.body = "<html>quota</html>"
			}
			checkDenied := func(got Source) {
				t.Helper()
				if got.ActiveSnapshot != head.ActiveSnapshot || got.AccessState != wantState || got.State != wantState {
					t.Fatal("provider denial superseded", got.State, got.AccessState)
				}
				selection(got, false)
			}
			blocked := refresh("deny", denial, tc.reason)
			checkDenied(blocked)
			if blocked.LastSync != now.Unix() {
				t.Fatal("denial did not use the completion clock")
			}
			if blocked.CandidateSnapshot != "" || lockSelection(t, held, now) == nil {
				t.Fatal("the provider denial left a review or signer permission alive")
			}
			var erased bool
			if err := fixtureOwner.QueryRowContext(ctx, `SELECT fetch_cache IS NULL FROM catalog_sources WHERE id=$1`, source.ID).Scan(&erased); err != nil || !erased {
				t.Fatal("old validators survived denial", err)
			}
			checkDenied(refresh("malformed", response{200, "<html>broken</html>", "", true}, "subscription_invalid"))
			if _, err = api.ReviewSnapshot(ctx, actor, review, "retired", now); !errors.Is(err, ErrConflict) {
				t.Fatal("retired candidate accepted", err)
			}
			// Simulate an existing database in which an older release preserved
			// the link across a denial. No migration can be assumed at read time.
			if _, err = fixtureOwner.ExecContext(ctx, `UPDATE catalog_sources SET candidate_snapshot=$1 WHERE id=$2`, candidate.ID, source.ID); err != nil {
				t.Fatal(err)
			}
			checkDenied(refresh("after-denial", response{code: 403, noCache: true}, "subscription_access_denied"))
			if _, err = api.ReviewSnapshot(ctx, actor, review, "legacy", now); !errors.Is(err, ErrDenied) {
				t.Fatal("legacy review reversed the provider denial", err)
			}
			checkDenied(refresh("bad-validator", response{code: 304, noCache: true}, "subscription_invalid"))
			if tc.name != "revoked" {
				checkDenied(refresh("no-new-proof", response{200, profiles(8), "", true}, "subscription_invalid"))
			}
			// Even an expired old head must not hide a new, unexpired review.
			now = now.Add(90 * time.Second)
			quota = fmt.Sprintf("upload=0;download=9;total=10;expire=%d", now.Add(time.Hour).Unix())
			fresh := refresh("recovered-fewer", response{200, profiles(6), quota, true}, "")
			if fresh.State != "quarantined" || fresh.AccessState != "unknown" || fresh.ActiveSnapshot != head.ActiveSnapshot ||
				fresh.CandidateSnapshot == "" || fresh.CandidateSnapshot == candidate.ID {
				t.Fatal("a fresh smaller response must await its own review")
			}
			selection(fresh, false)
			for _, probe := range []struct{ key, header string }{
				{"no-proof-during-review", ""},
				{"counters-during-review", "upload=0;download=2;total=10"},
			} {
				missing := refresh(probe.key, response{200, profiles(8), probe.header, true}, "subscription_invalid")
				if missing.State != "quarantined" || missing.AccessState != "unknown" ||
					missing.CandidateSnapshot != fresh.CandidateSnapshot || missing.ActiveSnapshot != fresh.ActiveSnapshot {
					t.Fatal("incomplete metadata inherited the blocked predecessor's quota")
				}
				selection(missing, false)
			}
			if _, err = api.ReviewSnapshot(ctx, actor, review, "prior", now); !errors.Is(err, ErrConflict) {
				t.Fatal("identical profile bytes authorized a retired review", err)
			}
			nextCandidate := snapshot(fresh.CandidateSnapshot).Snapshot
			if nextCandidate.Hash != candidate.Hash {
				t.Fatal("test requires the same profile content under a fresh snapshot ID")
			}
			review.Candidate, review.Hash = nextCandidate.ID, nextCandidate.Hash
			if got, err := api.ReviewSnapshot(ctx, actor, review, "approve", now); err != nil || got.ID != nextCandidate.ID || got.State != "active" {
				t.Fatal("fresh confirmation rejected", err)
			}
			head = read()
			selection(head, true)
			checkDenied(refresh("deny-again", denial, tc.reason))
			if historical, err := api.ReviewSnapshot(ctx, actor, review, "approve", now); err != nil || historical.ID != nextCandidate.ID {
				t.Fatal("lost-reply retry changed its original receipt", err)
			}
			checkDenied(read())
			restored := refresh("complete-recovery", response{200, profiles(10), quota, true}, "")
			if restored.State != "active" || restored.ActiveSnapshot == head.ActiveSnapshot {
				t.Fatal("a verified new full response could not restore access")
			}
			selection(restored, true)
		})
	}
}

func TestSQLProviderCountersCannotExtendConfirmedExpiry(t *testing.T) {
	for _, tc := range []struct {
		name, suffix string
		status       int
	}{
		{"full", "", 200},
		{"full-zero", ";expire=0", 200},
		{"conditional", "", 304},
		{"conditional-zero", ";expire=0", 304},
	} {
		t.Run(tc.name, func(t *testing.T) {
			api, store, actor, start := databaseFixture(t)
			ctx := t.Context()
			deadline := start.Add(time.Minute)
			renewal := deadline.Add(time.Hour)
			var requests atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				status, quota := 200, "upload=0;download=2;total=10"+tc.suffix
				switch request := requests.Add(1); request {
				case 1:
					quota = fmt.Sprintf("upload=0;download=1;total=10;expire=%d", deadline.Unix())
				case 2, 3:
					if r.Header.Get("If-None-Match") != `"known"` {
						t.Error("missing working validator")
					}
					status = tc.status
				case 4, 5:
					if r.Header.Get("If-None-Match") != "" {
						t.Error("expired source supplied a validator")
					}
					if request == 5 {
						quota = fmt.Sprintf("upload=0;download=3;total=10;expire=%d", renewal.Unix())
					}
				}
				w.Header().Set("Subscription-Userinfo", quota)
				if status == http.StatusNotModified {
					w.WriteHeader(status)
					return
				}
				w.Header().Set("ETag", `"known"`)
				_, _ = fmt.Fprint(w, "http://one.example.invalid:443")
			}))
			t.Cleanup(server.Close)
			ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
			credential, err := json.Marshal(FetchCredential{URL: server.URL, RootCA: string(ca), AllowedNetworks: []string{"127.0.0.1/32"}})
			if err != nil {
				t.Fatal(err)
			}
			source := sourceExample(start)
			source.Mode = "server"
			source, err = api.PutSource(ctx, actor, source, SecretPatch{Operation: "replace", Value: credential}, "create", start)
			if err != nil {
				t.Fatal(err)
			}
			refresh := func(key string, at time.Time, reason string) (Source, Snapshot) {
				t.Helper()
				queued, err := api.Queue(ctx, actor, source.ID, source.Revision, key, nil, at)
				if err != nil {
					t.Fatal(err)
				}
				worker := Worker{Store: store, FixtureLoopback: true, Clock: func() time.Time { return at }}
				job, err := worker.ProcessOne(ctx)
				if err != nil || job.ID != queued.ID || reason == "" && job.Phase != "succeeded" ||
					reason != "" && (job.Phase != "failed" || job.Reason != reason) {
					t.Fatal(key, "unexpected worker outcome", job.Phase, job.Reason, err)
				}
				got, err := api.GetSource(ctx, actor, source.ID, at)
				if err != nil {
					t.Fatal(err)
				}
				view, err := api.GetSnapshot(ctx, actor, source.ID, got.ActiveSnapshot, at)
				if err != nil {
					t.Fatal(err)
				}
				return got, view.Snapshot
			}
			_, initial := refresh("original", start, "")
			before := deadline.Add(-time.Second)
			active, head := refresh("before", before, "")
			if head.ID == initial.ID || !head.Quota.Known || head.Quota.Used != 2 || head.Quota.Limit != 10 ||
				head.Quota.ObservedAt != before.Unix() || head.Quota.ExpiresAt != deadline.Unix() || head.ValidUntil != deadline.Unix() {
				t.Fatal("refreshed counters did not retain the original deadline")
			}
			if until, err := sourceSelectionValid(active, head, "wifi", before); err != nil || until != deadline.Unix() {
				t.Fatal("wrong signing window before expiry", err)
			}
			if _, err := sourceSelectionValid(active, head, "wifi", deadline); !errors.Is(err, ErrDenied) {
				t.Fatal("signing still allowed at expiry", err)
			}
			blocked, _ := refresh("at-expiry", deadline, "subscription_expired")
			again, _ := refresh("after-expiry", deadline.Add(time.Second), "subscription_invalid")
			for _, got := range []Source{blocked, again} {
				if got.State != "expired" || got.AccessState != "expired" || got.ActiveSnapshot != head.ID || got.CandidateSnapshot != "" {
					t.Fatal("counters without a future date restored expired access")
				}
			}
			at := deadline.Add(2 * time.Second)
			restored, next := refresh("renewed", at, "")
			if until, err := sourceSelectionValid(restored, next, "wifi", at); err != nil || until != renewal.Unix() ||
				next.ID == head.ID || next.Quota.ExpiresAt != renewal.Unix() || requests.Load() != 5 {
				t.Fatal("fresh expiry did not restore eligibility", err)
			}
		})
	}
}

func TestSQLReviewUsesFreshCandidateAfterNaturalExpiry(t *testing.T) {
	for _, scenario := range []string{"fresh", "candidate_expired", "source_expired"} {
		t.Run(scenario, func(t *testing.T) {
			api, store, actor, start := databaseFixture(t)
			ctx := t.Context()
			headExpiry, candidateExpiry := start.Add(time.Minute), start.Add(3*time.Minute)
			var requests atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				expires, body := candidateExpiry, "http://one.example.invalid:443"
				switch requests.Add(1) {
				case 4:
					w.Header().Set("Subscription-Userinfo", "upload=0;download=2;total=10")
					fallthrough
				case 3:
					_, _ = fmt.Fprint(w, body)
					return
				case 1:
					expires = headExpiry
					body += "\nhttp://two.example.invalid:443"
				}
				w.Header().Set("Subscription-Userinfo", fmt.Sprintf("upload=0;download=1;total=10;expire=%d", expires.Unix()))
				_, _ = fmt.Fprint(w, body)
			}))
			t.Cleanup(server.Close)
			ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
			credential, err := json.Marshal(FetchCredential{URL: server.URL, RootCA: string(ca), AllowedNetworks: []string{"127.0.0.1/32"}})
			if err != nil {
				t.Fatal(err)
			}
			source := sourceExample(start)
			source.Mode = "server"
			if scenario == "source_expired" {
				source.ValidUntil = start.Add(2 * time.Minute).Unix()
			}
			source, err = api.PutSource(ctx, actor, source, SecretPatch{Operation: "replace", Value: credential}, "create", start)
			if err != nil {
				t.Fatal(err)
			}
			refresh := func(id string, at time.Time) Source {
				t.Helper()
				q, err := api.Queue(ctx, actor, source.ID, source.Revision, id, nil, at)
				if err != nil {
					t.Fatal(err)
				}
				w := Worker{Store: store, FixtureLoopback: true, Clock: func() time.Time { return at }}
				job, err := w.ProcessOne(ctx)
				if err != nil || job.ID != q.ID {
					t.Fatal("provider response was not processed", err)
				}
				if id == "no-quota" || id == "counters-only" {
					if job.Phase != "failed" || job.Reason != "subscription_invalid" {
						t.Fatal("incomplete metadata inherited an expired deadline", job.Phase, job.Reason)
					}
				} else if job.Phase != "succeeded" {
					t.Fatal("provider response failed", job.Reason)
				}
				s, err := api.GetSource(ctx, actor, source.ID, at)
				if err != nil {
					t.Fatal(err)
				}
				return s
			}
			initial := refresh("first", start)
			expired, err := api.GetSource(ctx, actor, source.ID, headExpiry)
			if err != nil || expired.State != "expired" || expired.AccessState != "allowed" {
				t.Fatal("missing natural expiry at the exact boundary", err)
			}
			pending := refresh("second", headExpiry)
			if pending.State != "quarantined" || pending.AccessState != "allowed" ||
				pending.ActiveSnapshot != initial.ActiveSnapshot || pending.CandidateSnapshot == pending.ActiveSnapshot {
				t.Fatal("the expired head hid a fresh candidate")
			}
			for _, key := range []string{"no-quota", "counters-only"} {
				again := refresh(key, headExpiry)
				if again.State != "quarantined" || again.AccessState != "allowed" ||
					again.ActiveSnapshot != pending.ActiveSnapshot || again.CandidateSnapshot != pending.CandidateSnapshot {
					t.Fatal("incomplete metadata retired a fresh review")
				}
			}
			old, err := api.GetSnapshot(ctx, actor, source.ID, pending.ActiveSnapshot, headExpiry)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = sourceSelectionValid(pending, old.Snapshot, "wifi", headExpiry); !errors.Is(err, ErrDenied) {
				t.Fatal("the fresh review renewed signer permission on the old head", err)
			}
			next, err := api.GetSnapshot(ctx, actor, source.ID, pending.CandidateSnapshot, headExpiry)
			if err != nil || next.Snapshot.Reason != "excessive_removal" || next.Snapshot.Quota.ExpiresAt != candidateExpiry.Unix() {
				t.Fatal("unexpected candidate metadata", err)
			}
			at, state := headExpiry, "quarantined"
			var want error
			switch scenario {
			case "candidate_expired":
				at, state, want = candidateExpiry, "expired", ErrDenied
			case "source_expired":
				at, state, want = time.Unix(source.ValidUntil, 0), "expired", ErrConflict
			}
			page, err := api.ListSources(ctx, actor, source.Owner, "", at)
			if err != nil || len(page.Sources) != 1 || page.Sources[0].State != state {
				t.Fatal("inventory displayed the wrong review deadline", err)
			}
			review := Review{source.ID, source.Revision, next.Snapshot.ID, next.Snapshot.Hash, initial.ActiveSnapshot, true}
			_, err = api.ReviewSnapshot(ctx, actor, review, "approve", at)
			if !errors.Is(err, want) {
				t.Fatal("unexpected review outcome", err)
			}
			after, err := api.GetSource(ctx, actor, source.ID, at)
			if err != nil || requests.Load() != 4 {
				t.Fatal("provider was consulted again", err)
			}
			if want != nil {
				if after.State != "expired" || after.ActiveSnapshot != initial.ActiveSnapshot {
					t.Fatal("an expired review changed the head")
				}
			} else if after.State != "active" || after.ActiveSnapshot != next.Snapshot.ID {
				t.Fatal("approved fresh candidate was not activated")
			}
		})
	}
}

func TestSQLDeviceReviewWaitsForProviderOutcome(t *testing.T) {
	for _, tc := range []struct{ name, denial, reason string }{
		{"revoked", "revoked", "subscription_access_revoked"},
		{"expired", "expired", "subscription_expired"},
		{"quota_exhausted", "quota_exhausted", "quota_exhausted"},
		{"empty-expired", "expired", "subscription_expired"},
		{"empty-exhausted", "quota_exhausted", "quota_exhausted"},
		{"html-expired", "expired", "subscription_expired"},
		{"html-exhausted", "quota_exhausted", "quota_exhausted"},
		{"expired-during-empty", "expired", "subscription_expired"},
		{"expired-during-no-content", "expired", "subscription_expired"},
		{"expired-during-html", "expired", "subscription_expired"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			api, store, actor, now := databaseFixture(t)
			api.DeviceFetchEnabled, store.DeviceFetchEnabled = true, true
			ctx := t.Context()
			source := sourceExample(now)
			source.Mode, source.FetchDeviceID = "device", "device-a"
			source, err := api.PutSource(ctx, actor, source, SecretPatch{Operation: "replace",
				Value: []byte(`{"url":"https://subscription.example.invalid"}`)}, "create", now)
			if err != nil {
				t.Fatal(err)
			}
			scope := DeviceFetchScope{source.Owner, source.FetchDeviceID}
			var elapsed time.Duration
			worker := Worker{Store: store, Clock: func() time.Time {
				at := now
				now = now.Add(elapsed)
				elapsed = 0
				return at
			}}
			transaction := func(run func(*sql.Tx) error) {
				t.Helper()
				tx, err := fixtureWorker.BeginTx(ctx, nil)
				if err != nil {
					t.Fatal(err)
				}
				defer tx.Rollback()
				if err := run(tx); err != nil {
					t.Fatal(err)
				}
				if err := tx.Commit(); err != nil {
					t.Fatal(err)
				}
			}
			var review Review
			deliver := func(request, metadata, body, reason string, pending bool) (Source, func()) {
				t.Helper()
				queued, err := api.Queue(ctx, actor, source.ID, source.Revision, request, nil, now)
				if err != nil {
					t.Fatal(err)
				}
				var lease DeviceFetchLease
				transaction(func(tx *sql.Tx) error {
					var e error
					lease, e = store.ClaimDeviceFetchWithValidators(ctx, tx, scope, now)
					return e
				})
				if lease.JobID != queued.ID || lease.Lease == "" || request == "old-validator" && lease.Validators != nil {
					t.Fatal("invalid lease or obsolete validators")
				}
				if (request == "reduced" || request == "denial") && (lease.Validators == nil || lease.Validators.ETag != `"known"`) {
					t.Fatal("empty response discarded the approved snapshot validator")
				}
				if pending {
					if _, err = api.ReviewSnapshot(ctx, actor, review, "during-lease", now); !errors.Is(err, ErrConflict) {
						t.Fatal("review displaced a live device fetch", err)
					}
				}
				payload := fixtureProviderResult(metadata, body)
				submit := func() {
					t.Helper()
					transaction(func(tx *sql.Tx) error {
						return store.AcceptDeviceFetch(ctx, tx, scope, lease.JobID, lease.Lease, payload, now)
					})
				}
				submit()
				if pending {
					if _, err = api.ReviewSnapshot(ctx, actor, review, "before-parser", now); !errors.Is(err, ErrConflict) {
						t.Fatal("review displaced an accepted device result", err)
					}
				}
				job, err := worker.ProcessOne(ctx)
				if err != nil || job.ID != lease.JobID ||
					reason == "" && job.Phase != "succeeded" || reason != "" && (job.Phase != "failed" || job.Reason != reason) {
					t.Fatal(request, "wrong device receipt", job.Phase, job.Reason, err)
				}
				receipt, err := api.GetJob(ctx, actor, job.ID, now)
				if err != nil || receipt.Job.Phase != job.Phase || reason != "" && receipt.Job.Reason != reason || receipt.LeaseExpiresAt != 0 {
					t.Fatal(request, "missing terminal device receipt", err)
				}
				got, err := api.GetSource(ctx, actor, source.ID, now)
				if err != nil {
					t.Fatal(err)
				}
				return got, submit
			}
			const one = "http://one.example.invalid:443"
			const full = one + "\nhttp://two.example.invalid:443"
			const ok = `{"status":200,"etag":"\"known\""}`
			original := ok
			deadline := now.Add(time.Minute).Unix()
			if tc.name == "expired" {
				original = fmt.Sprintf(`{"status":200,"etag":"\"known\"","quota":"upload=0;download=1;total=10;expire=%d"}`, deadline)
			}
			first, _ := deliver("original", original, full, "", false)
			if tc.name == "expired" {
				first, _ = deliver("device-counters", `{"status":304,"quota":"upload=0;download=2;total=10"}`, "", "", false)
			}
			working, err := api.GetSnapshot(ctx, actor, source.ID, first.ActiveSnapshot, now)
			if err != nil || len(working.Profiles) != 2 {
				t.Fatal("missing working device snapshot", err)
			}
			if tc.name == "expired" && (working.Snapshot.Quota.Used != 2 || working.Snapshot.Quota.ExpiresAt != deadline ||
				working.Snapshot.ValidUntil != deadline) {
				t.Fatal("device revalidation lost the approved expiry or fresh counters")
			}
			reader := *store
			reader.DB = fixturePublisher
			prepare := func() (*PreparedSelection, error) {
				refs := []ProfileReference{{source.ID, working.Profiles[0].ID}}
				return reader.PrepareSelection(ctx, SelectionTarget{source.Owner, source.FetchDeviceID}, refs, "wifi", now.Add(time.Hour).Unix(), now)
			}
			empty, _ := deliver("empty-200", `{"status":200,"empty":true}`, "", "subscription_empty_response", false)
			if empty.State != "quarantined" || empty.AccessState != "allowed" || empty.ActiveSnapshot != first.ActiveSnapshot || empty.CandidateSnapshot != first.CandidateSnapshot {
				t.Fatal("empty response replaced a working snapshot or created an empty candidate")
			}
			reduced, _ := deliver("reduced", ok, one, "", false)
			view, err := api.GetSnapshot(ctx, actor, reduced.ID, reduced.CandidateSnapshot, now)
			if err != nil || reduced.State != "quarantined" || first.ActiveSnapshot == reduced.CandidateSnapshot {
				t.Fatal("missing review", err)
			}
			review = Review{source.ID, source.Revision, view.Snapshot.ID, view.Snapshot.Hash, first.ActiveSnapshot, true}
			for _, status := range []int{401, 403, 204} {
				meta, reason := fmt.Sprintf(`{"status":%d}`, status), "subscription_access_denied"
				if status == 204 {
					meta, reason = `{"status":204,"empty":true,"quota":"upload=0;download=1;total=10"}`, "subscription_empty_response"
				}
				got, _ := deliver(fmt.Sprintf("status-%d", status), meta, "", reason, false)
				if got.State != "quarantined" || got.AccessState != "allowed" || got.CandidateSnapshot != review.Candidate || got.ActiveSnapshot != review.Active {
					t.Fatal("a device failure revoked access or dropped the pending candidate")
				}
			}
			if tc.name == "expired-during-html" {
				for _, tc := range []struct{ key, metadata string }{
					{"html-plain", `{"html":true,"status":200}`},
					{"html-future", fmt.Sprintf(`{"html":true,"quota":"upload=1;download=1;total=10;expire=%d","status":200}`, now.Add(time.Hour).Unix())},
					{"html-ambiguous", `{"html":true,"quota":"upload=1;download=1;total=10;expire=1;expire=2","status":200}`},
				} {
					got, _ := deliver(tc.key, tc.metadata, "", "subscription_invalid", false)
					if got.State != "quarantined" || got.AccessState != "allowed" ||
						got.CandidateSnapshot != review.Candidate || got.ActiveSnapshot != review.Active {
						t.Fatal("HTML replaced an approved snapshot or pending review")
					}
				}
				var snapshots int
				if err := fixtureOwner.QueryRowContext(ctx, `SELECT count(*) FROM catalog_snapshots WHERE source_id=$1`, source.ID).Scan(&snapshots); err != nil || snapshots != 2 {
					t.Fatal("HTML created an importable snapshot", err)
				}
			}
			held, err := prepare()
			if err != nil || held == nil || lockSelection(t, held, now) != nil {
				t.Fatal("empty response disabled the working selection", err)
			}
			meta, body := `{"status":410}`, ""
			switch tc.name {
			case "expired":
				meta, body = fmt.Sprintf(`{"status":200,"quota":"upload=1;download=1;total=10;expire=%d"}`, now.Unix()), "<html>expired</html>"
			case "quota_exhausted":
				meta, body = `{"status":200,"quota":"upload=1;download=9;total=10"}`, "<html>quota</html>"
			case "empty-expired":
				meta = fmt.Sprintf(`{"status":204,"empty":true,"quota":"upload=1;download=1;total=10;expire=%d"}`, now.Unix())
			case "empty-exhausted":
				meta = `{"status":200,"empty":true,"quota":"upload=1;download=9;total=10"}`
			case "html-expired":
				meta = fmt.Sprintf(`{"status":200,"html":true,"quota":"upload=1;download=1;total=10;expire=%d"}`, now.Unix())
			case "html-exhausted":
				meta = `{"status":200,"html":true,"quota":"upload=1;download=9;total=10"}`
			case "expired-during-empty", "expired-during-no-content", "expired-during-html":
				// Valid on claim, expired by the worker's completion clock.
				elapsed = 2 * time.Second
				status, marker := 200, "empty"
				if tc.name == "expired-during-no-content" {
					status = 204
				} else if tc.name == "expired-during-html" {
					marker = "html"
				}
				meta = fmt.Sprintf(`{"status":%d,"%s":true,"quota":"upload=1;download=1;total=10;expire=%d"}`, status, marker, now.Add(time.Second).Unix())
			}
			blocked, replay := deliver("denial", meta, body, tc.reason, true)
			if blocked.LastSync != now.Unix() || blocked.State != tc.denial || blocked.AccessState != tc.denial ||
				blocked.CandidateSnapshot != "" || blocked.ActiveSnapshot != review.Active {
				t.Fatal("authoritative signed outcome was dropped", blocked.State)
			}
			if fresh, err := prepare(); !errors.Is(err, ErrDenied) || fresh != nil || lockSelection(t, held, now) == nil {
				t.Fatal("provider denial left a usable selection", err)
			}
			stillDenied, _ := deliver("old-validator", `{"status":304}`, "", "subscription_invalid", false)
			if stillDenied.State != tc.denial || stillDenied.ActiveSnapshot != review.Active {
				t.Fatal("old validators restored access")
			}
			restored, _ := deliver("new-proof", fmt.Sprintf(`{"status":200,"quota":"upload=0;download=1;total=10;expire=%d"}`, now.Add(time.Hour).Unix()), full, "", false)
			replay()
			after, err := api.GetSource(ctx, actor, source.ID, now)
			if err != nil || restored.State != "active" || restored.ActiveSnapshot == review.Active ||
				after.ActiveSnapshot != restored.ActiveSnapshot || after.AccessState != "allowed" {
				t.Fatal("replayed denial overrode fresh evidence", err)
			}
		})
	}
}
