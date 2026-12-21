//go:build postgres

package catalog

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"
)

func TestSQLScheduledIntegrityFailureIsLocalAndBounded(t *testing.T) {
	for _, broken := range []int{1, 16} {
		t.Run(fmt.Sprintf("damaged_%d", broken), func(t *testing.T) {
			ctx := t.Context()
			api, store, actor, now := databaseFixture(t)
			manual := mustSource(t, api, actor, sourceExample(now), "manual", now)
			job, err := api.Queue(ctx, actor, manual.ID, manual.Revision, "queued", []byte("http://queued.example.invalid:443"), now)
			if err != nil {
				t.Fatal(err)
			}
			secret, err := json.Marshal(FetchCredential{URL: "https://proxy.example.invalid/subscription"})
			if err != nil {
				t.Fatal(err)
			}
			var original []byte
			for i := 0; i <= broken; i++ {
				s := sourceExample(now)
				s.ID, s.Mode = fmt.Sprintf("scheduled-%02d", i), "server"
				if _, err = api.PutSource(ctx, actor, s, SecretPatch{Operation: "replace", Value: secret}, "create-"+s.ID, now); err != nil {
					t.Fatal(err)
				}
				if i == broken {
					break
				}
				var raw []byte
				if err = fixtureOwner.QueryRow("SELECT spec FROM catalog_sources WHERE id=$1", s.ID).Scan(&raw); err != nil {
					t.Fatal(err)
				}
				if i == 0 {
					original = append([]byte(nil), raw...)
				}
				raw[len(raw)-1] ^= 1
				if _, err = fixtureAPI.Exec("UPDATE catalog_sources SET spec=$2 WHERE id=$1", s.ID, raw); err != nil {
					t.Fatal(err)
				}
			}
			if _, err = api.GetSource(ctx, actor, "scheduled-00", now); !errors.Is(err, ErrUnavailable) {
				t.Fatal("source detail exposed a different failure")
			}
			count, err := store.Schedule(ctx, now)
			if !errors.Is(err, ErrSkippedSources) || (broken == 1 && count != 1) || (broken == 16 && count != 0) {
				t.Fatal("unexpected first batch", count, err)
			}
			if broken == 16 {
				// A failed transaction must not advance the in-memory continuation.
				cancelled, stop := context.WithCancel(ctx)
				stop()
				if n, e := store.Schedule(cancelled, now); n != 0 || !errors.Is(e, ErrUnavailable) {
					t.Fatal("cancelled scheduling committed")
				}
				if n, e := store.Schedule(ctx, now); n != 1 || e != nil {
					t.Fatal("full page blocked later healthy source", n, e)
				}
			}
			var total, unexpected int
			if err = fixtureOwner.QueryRow("SELECT count(*),count(*) FILTER (WHERE source_id<>$1 AND id<>$2) FROM catalog_jobs", fmt.Sprintf("scheduled-%02d", broken), job.ID).Scan(&total, &unexpected); err != nil || total != 2 || unexpected != 0 {
				t.Fatal("queued a damaged row or lost healthy work", err)
			}
			// Keep newly scheduled fetches out of the claim window. Avoid any network
			// activity even if the scheduling order happens to change.
			if _, err = fixtureOwner.Exec("UPDATE catalog_jobs SET not_before=$1 WHERE kind='fetch'", now.Unix()+60); err != nil {
				t.Fatal(err)
			}
			worker := Worker{Store: store, Clock: func() time.Time { return now }}
			if processed, e := worker.ProcessOne(ctx); e != nil || processed.ID != job.ID || processed.Phase != "succeeded" {
				t.Fatal("unrelated queued import did not finish", e)
			}
			if _, err = fixtureAPI.Exec("UPDATE catalog_sources SET spec=$1 WHERE id='scheduled-00'", original); err != nil {
				t.Fatal(err)
			}
			n, e := store.Schedule(ctx, now)
			if n != 1 || (broken == 1 && e != nil) || (broken == 16 && !errors.Is(e, ErrSkippedSources)) {
				t.Fatal("repair was hidden or caused a duplicate", n, e)
			}
			if err = fixtureOwner.QueryRow("SELECT count(*) FROM catalog_jobs WHERE source_id='scheduled-00'").Scan(&total); err != nil || total != 1 {
				t.Fatal("repaired source not scheduled exactly once", err)
			}
		})
	}
}
