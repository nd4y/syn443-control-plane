//go:build postgres

package catalog

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"
)

func TestSQLClaimRequiresReadableSourceBeforeSpendingAttempts(t *testing.T) {
	payload := []byte("http://queued.example.invalid:443")
	queue := func(t *testing.T, api *Store, actor Actor, id string, at time.Time) Job {
		t.Helper()
		source := sourceExample(at)
		source.ID = id
		source = mustSource(t, api, actor, source, "create-"+id, at)
		job, err := api.Queue(t.Context(), actor, id, source.Revision, "queue-"+id, payload, at)
		if err != nil || job.ID == "" || job.Deadline != at.Unix()+900 {
			t.Fatal("manual job not queued with its original deadline", err)
		}
		return job
	}
	untouched := func(t *testing.T, jobs ...Job) {
		t.Helper()
		for _, job := range jobs {
			var intact bool
			if err := fixtureOwner.QueryRowContext(t.Context(), `SELECT phase='queued' AND attempts=0 AND deadline=$2
				AND lease='' AND lease_until=0 AND payload IS NOT NULL FROM catalog_jobs WHERE id=$1`,
				job.ID, job.Deadline).Scan(&intact); err != nil || !intact {
				t.Fatal("unreadable source consumed or changed queued work", err)
			}
		}
	}
	firstClaim := func(t *testing.T, worker *Store, want Job, at time.Time) {
		t.Helper()
		job, err := worker.Claim(t.Context(), at)
		if err != nil || job.ID != want.ID || job.SourceID != want.SourceID || job.Deadline != want.Deadline ||
			job.Phase != "running" || job.Attempts != 1 || job.Lease == "" || job.LeaseUntil <= at.Unix() {
			t.Fatal("expected first live claim of the original job", err)
		}
		source, _, _, raw, err := worker.JobInput(t.Context(), job, at)
		if err != nil || source.ID != want.SourceID || !bytes.Equal(raw, payload) {
			t.Fatal("original input did not survive claim admission", err)
		}
	}

	t.Run("wrong_key", func(t *testing.T) {
		ctx := t.Context()
		api, worker, actor, now, key := databaseFixtureWithKey(t)
		job := queue(t, api, actor, "manual", now)
		// A separate due source makes the worker enter the partial schedule path.
		due := sourceExample(now)
		due.ID, due.Mode = "scheduled", "server"
		secret, err := json.Marshal(FetchCredential{URL: "https://proxy.example.invalid/subscription"})
		if err != nil {
			t.Fatal(err)
		}
		if _, err = api.PutSource(ctx, actor, due, SecretPatch{Operation: "replace", Value: secret}, "create-scheduled", now); err != nil {
			t.Fatal(err)
		}
		wrongKey := bytes.Clone(key)
		wrongKey[0] ^= 1
		other, err := NewStore(fixtureWorker, wrongKey)
		if err != nil {
			t.Fatal(err)
		}
		if count, err := other.Schedule(ctx, now); count != 0 || !errors.Is(err, ErrSkippedSources) {
			t.Fatal("unreadable scheduled source was not isolated", count, err)
		}
		// Cross eight would-be leases, still inside the original job deadline.
		at := now
		for i := 0; i < 8; i++ {
			if got, err := other.Claim(ctx, at); got != (Job{}) || !errors.Is(err, ErrUnavailable) {
				t.Fatal("worker with wrong key received a claim or reported an empty queue", i, err)
			}
			untouched(t, job)
			at = at.Add(61 * time.Second)
		}
		firstClaim(t, worker, job, at)
	})

	t.Run("damaged_prefix", func(t *testing.T) {
		ctx := t.Context()
		api, worker, actor, now := databaseFixture(t)
		// Distinct not_before values make the prefix independent of random job IDs.
		var damaged [8]Job
		var original []byte
		for i := range damaged {
			job := queue(t, api, actor, fmt.Sprintf("prefix-%02d", i), now.Add(time.Duration(i)*time.Second))
			damaged[i] = job
			var spec []byte
			if err := fixtureOwner.QueryRowContext(ctx, "SELECT spec FROM catalog_sources WHERE id=$1", job.SourceID).Scan(&spec); err != nil || len(spec) == 0 {
				t.Fatal("missing source record", err)
			}
			if i == 0 {
				original = bytes.Clone(spec)
			}
			spec[len(spec)-1] ^= 1
			if _, err := fixtureAPI.ExecContext(ctx, "UPDATE catalog_sources SET spec=$2 WHERE id=$1", job.SourceID, spec); err != nil {
				t.Fatal(err)
			}
		}
		at := now.Add(8 * time.Second)
		healthy := queue(t, api, actor, "healthy", at)
		if got, err := worker.Claim(ctx, at); got != (Job{}) || !errors.Is(err, ErrUnavailable) {
			t.Fatal("expected one bounded page of unreadable sources", err)
		}
		untouched(t, damaged[:]...)
		untouched(t, healthy)
		firstClaim(t, worker, healthy, at)
		untouched(t, damaged[:]...)
		if _, err := fixtureAPI.ExecContext(ctx, "UPDATE catalog_sources SET spec=$2 WHERE id=$1", damaged[0].SourceID, original); err != nil {
			t.Fatal(err)
		}
		firstClaim(t, worker, damaged[0], at.Add(time.Second))
		untouched(t, damaged[1:]...)
	})
}
