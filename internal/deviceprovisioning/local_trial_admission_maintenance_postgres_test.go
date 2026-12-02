//go:build postgres

package deviceprovisioning

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/localtrial"
)

func trialCompactionExpiry(t *testing.T, f *trialAdmissionFixture) time.Time {
	t.Helper()
	var until int64
	if err := fixtureOwner.QueryRow(`SELECT until_ms FROM managed_local_trial_witnesses WHERE id=$1`, f.request.WitnessID).Scan(&until); err != nil {
		t.Fatal(err)
	}
	return time.UnixMilli(until)
}

func trialCompact(t *testing.T, at time.Time, batch int) localtrial.AdmissionMaintenanceSummary {
	t.Helper()
	got, err := localtrial.MaintainAdmissions(t.Context(), fixtureOwner, at, localtrial.MinAdmissionRetention, batch)
	if err != nil {
		t.Fatal("bounded owner compaction", err)
	}
	return got
}

func trialCompactionCounts(t *testing.T, witness, admission, witnessStone, admissionStone, audit int) {
	t.Helper()
	var w, a, wt, at, au int
	err := fixtureOwner.QueryRow(`SELECT (SELECT count(*) FROM managed_local_trial_witnesses),
 (SELECT count(*) FROM managed_local_trial_admissions),(SELECT count(*) FROM managed_local_trial_witness_tombstones),
 (SELECT count(*) FROM managed_local_trial_admission_tombstones),
 (SELECT count(*) FROM catalog_audit WHERE action IN('configuration.local-trial.witness.compact','configuration.local-trial.admission.compact'))`).Scan(&w, &a, &wt, &at, &au)
	if err != nil || w != witness || a != admission || wt != witnessStone || at != admissionStone || au != audit {
		t.Fatal("compaction lineage counts", w, a, wt, at, au, err)
	}
}

func TestLocalTrialAdmissionCompactionPreservesLiveRowsAndExactRetentionBoundary(t *testing.T) {
	f := newTrialAdmissionFixture(t)
	f.witness(t)
	first := trialAdmissionView(t, f.call(t))
	expiry := trialCompactionExpiry(t, f)
	for _, at := range []time.Time{f.now().Truncate(time.Millisecond), expiry, expiry.Add(localtrial.MinAdmissionRetention - time.Millisecond)} {
		if got := trialCompact(t, at, 1); got.Witnesses != 0 || got.Admissions != 0 {
			t.Fatal("compacted before explicit retention")
		}
		trialCompactionCounts(t, 1, 1, 0, 0, 0)
	}
	if retry := trialAdmissionView(t, f.call(t)); retry != first {
		t.Fatal("maintenance changed live first reply")
	}
	if got := trialCompact(t, expiry.Add(localtrial.MinAdmissionRetention), 1); got.Witnesses != 1 || got.Admissions != 1 {
		t.Fatal("exact cutoff did not compact one chain")
	}
	trialCompactionCounts(t, 0, 0, 1, 1, 2)
	if got := trialCompact(t, expiry.Add(localtrial.MinAdmissionRetention), 1); got.Witnesses != 0 || got.Admissions != 0 {
		t.Fatal("repeated compaction changed first tombstones")
	}
	trialCompactionCounts(t, 0, 0, 1, 1, 2)
}

func TestLocalTrialAdmissionCompactionRetainsFirstHashesAndRejectsFreshDPoPReuse(t *testing.T) {
	f := newTrialAdmissionFixture(t)
	body := f.witness(t)
	first := trialAdmissionView(t, f.call(t))
	expiry := trialCompactionExpiry(t, f)
	var bodyHash, intentHash string
	var firstAudit int64
	if err := fixtureOwner.QueryRow(`SELECT body_hash,intent_hash,audit_id FROM managed_local_trial_witnesses WHERE id=$1`, f.request.WitnessID).Scan(&bodyHash, &intentHash, &firstAudit); err != nil {
		t.Fatal(err)
	}
	trialCompact(t, expiry.Add(localtrial.MinAdmissionRetention), 1)
	var original bool
	if err := fixtureOwner.QueryRow(`SELECT w.body_hash=$2 AND w.intent_hash=$3 AND w.until_ms=$4 AND w.source_audit_id=$5
 AND a.id=$6 AND a.witness_id=w.id AND a.actor=$7 AND a.request_id=$8
 AND x.before_hash=w.body_hash AND x.after_hash=w.lineage_hash AND x.outcome='compacted' AND x.service_actor=current_user
 AND EXISTS(SELECT 1 FROM catalog_audit WHERE id=w.source_audit_id AND outcome='accepted')
 FROM managed_local_trial_witness_tombstones w JOIN managed_local_trial_admission_tombstones a ON a.witness_id=w.id
 JOIN catalog_audit x ON x.id=w.compaction_audit_id WHERE w.id=$1`, f.request.WitnessID, bodyHash, intentHash, expiry.UnixMilli(), firstAudit, first.AdmissionID, f.n.actor.ID, f.requestID).Scan(&original); err != nil || !original {
		t.Fatal("original immutable hashes/deadline/audit lost", err)
	}
	// Maintenance uses its trusted future cutoff. These independently signed
	// requests deliberately retain the earlier, still-valid runtime authority.
	// This adversarial clock lag proves safety comes from durable identity, not
	// from assuming all services already reject the original expired lease.
	if got := f.deviceCall(t, "POST", trialWitnessPath, body, f.n.f.phone, true); got.Code != http.StatusConflict {
		t.Fatal("fresh proof resurrected compacted witness", got.Code)
	}
	if got := f.call(t); got.Code != http.StatusForbidden {
		t.Fatal("compacted admission exposed success", got.Code)
	}
	changed := f.request
	changed.PreviewHash = identity.Hash([]byte("synthetic changed preview"))
	if got := f.deviceCall(t, "POST", trialWitnessPath, f.witnessBody(t, changed, f.requestID), f.n.f.phone, true); got.Code != http.StatusConflict {
		t.Fatal("changed body reused retired trial", got.Code)
	}
	trialCompactionCounts(t, 0, 0, 1, 1, 2)
	// A genuinely different trial may get a witness, but the same original
	// actor/request identity cannot be rebound to it by Control.
	f.request.TrialID = identity.Hash([]byte("synthetic subsequent trial"))
	raw := f.witnessBody(t, f.request, f.requestID)
	got := f.deviceCall(t, "POST", trialWitnessPath, raw, f.n.f.phone, true)
	var next struct {
		SchemaVersion int    `json:"schemaVersion"`
		WitnessID     string `json:"witnessId"`
		ExpiresAtMs   int64  `json:"expiresAtMs"`
	}
	if got.Code != http.StatusOK || identity.Decode(got.Body.Bytes(), &next, true) != nil {
		t.Fatal("unrelated trial blocked", got.Code)
	}
	f.request.WitnessID = next.WitnessID
	if got := f.call(t); got.Code != http.StatusConflict {
		t.Fatal("retired actor/request was reassigned", got.Code)
	}
	trialCompactionCounts(t, 1, 0, 1, 1, 2)
}

func TestLocalTrialAdmissionCompactionRollsBackTombstonesAndDeletesOnAuditFailure(t *testing.T) {
	f := newTrialAdmissionFixture(t)
	f.witness(t)
	trialAdmissionView(t, f.call(t))
	expiry := trialCompactionExpiry(t, f)
	if _, err := fixtureOwner.Exec(`CREATE FUNCTION fixture_trial_compact_audit() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN
 IF NEW.action='configuration.local-trial.witness.compact' THEN RAISE EXCEPTION 'synthetic compaction audit failure';END IF;RETURN NEW;END$$;
 CREATE TRIGGER fixture_trial_compact_audit BEFORE INSERT ON catalog_audit FOR EACH ROW EXECUTE FUNCTION fixture_trial_compact_audit()`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		fixtureOwner.Exec(`DROP TRIGGER IF EXISTS fixture_trial_compact_audit ON catalog_audit;DROP FUNCTION IF EXISTS fixture_trial_compact_audit()`)
	})
	if _, err := localtrial.MaintainAdmissions(t.Context(), fixtureOwner, expiry.Add(localtrial.MinAdmissionRetention), localtrial.MinAdmissionRetention, 1); !errors.Is(err, localtrial.ErrMaintenanceUnavailable) {
		t.Fatal("required audit did not fail closed", err)
	}
	trialCompactionCounts(t, 1, 1, 0, 0, 0)
	if _, err := fixtureOwner.Exec(`DROP TRIGGER fixture_trial_compact_audit ON catalog_audit`); err != nil {
		t.Fatal(err)
	}
	trialCompact(t, expiry.Add(localtrial.MinAdmissionRetention), 1)
	trialCompactionCounts(t, 0, 0, 1, 1, 2)
}

func waitTrialCompactionLock(t *testing.T, role, kind string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for {
		var waiting bool
		err := fixtureOwner.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM pg_locks l JOIN pg_stat_activity s ON s.pid=l.pid
 WHERE NOT l.granted AND l.locktype=$2 AND s.usename=CASE WHEN $1='owner' THEN current_user ELSE $1 END)`, role, kind).Scan(&waiting)
		if err != nil {
			t.Fatal("bounded lock observation", err)
		}
		if waiting {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatal("required row/advisory waiter was not observed")
		case <-ticker.C:
		}
	}
}

func TestLocalTrialAdmissionCompactionSerializesExpiredWitnessAndPairedRetries(t *testing.T) {
	for _, paired := range []bool{false, true} {
		name := "witness"
		if paired {
			name = "paired"
		}
		t.Run(name, func(t *testing.T) {
			f := newTrialAdmissionFixture(t)
			body := f.witness(t)
			if paired {
				trialAdmissionView(t, f.call(t))
			}
			expiry := trialCompactionExpiry(t, f)
			// The witness-only runtime is past the first expiry. For the paired
			// race retain the earlier clock, keeping the signed admin preview
			// valid so both real HTTP paths reach their SQL row waits. Owner
			// time is past both original deadlines plus retention in either case;
			// this adversarial clock-lag case never edits authority in SQL.
			if !paired {
				f.offset.Add(expiry.Add(time.Millisecond).Sub(f.now()).Nanoseconds())
			}
			hold, err := fixtureOwner.BeginTx(t.Context(), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer hold.Rollback()
			if _, err = hold.Exec(`SELECT pg_advisory_xact_lock(78221341)`); err != nil {
				t.Fatal(err)
			}
			if _, err = fixtureOwner.Exec(`CREATE FUNCTION fixture_trial_compact_wait() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN
 IF NEW.action IN('configuration.local-trial.witness.compact','configuration.local-trial.admission.compact') THEN PERFORM pg_advisory_xact_lock(78221341);END IF;RETURN NEW;END$$;
 CREATE TRIGGER fixture_trial_compact_wait BEFORE INSERT ON catalog_audit FOR EACH ROW EXECUTE FUNCTION fixture_trial_compact_wait()`); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				fixtureOwner.Exec(`DROP TRIGGER IF EXISTS fixture_trial_compact_wait ON catalog_audit;DROP FUNCTION IF EXISTS fixture_trial_compact_wait()`)
			})
			compacted := make(chan error, 1)
			go func() {
				_, err := localtrial.MaintainAdmissions(t.Context(), fixtureOwner, expiry.Add(localtrial.MinAdmissionRetention), localtrial.MinAdmissionRetention, 1)
				compacted <- err
			}()
			waitTrialCompactionLock(t, "owner", "advisory")
			request := f.deviceRequest(t, "POST", trialWitnessPath, body, f.n.f.phone)
			replied := make(chan int, 1)
			go func() {
				w := httptest.NewRecorder()
				f.device.ServeHTTP(&trialDeadlineRecorder{ResponseRecorder: w}, request)
				replied <- w.Code
			}()
			waitTrialCompactionLock(t, "syn443_identity_api", "transactionid")
			var admin chan int
			if paired {
				admin = make(chan int, 1)
				req := f.controlRequest(t, f.request, f.requestID)
				go func() {
					w := httptest.NewRecorder()
					f.api.ServeHTTP(&trialDeadlineRecorder{ResponseRecorder: w}, req)
					admin <- w.Code
				}()
				waitTrialCompactionLock(t, "syn443_control_api", "transactionid")
			}
			if err := hold.Rollback(); err != nil {
				t.Fatal(err)
			}
			select {
			case err := <-compacted:
				if err != nil {
					t.Fatal("actual compaction", err)
				}
			case <-time.After(6 * time.Second):
				t.Fatal("compaction did not terminate")
			}
			select {
			case code := <-replied:
				if code != http.StatusConflict {
					t.Fatal("waiting fresh DPoP recreated witness", code)
				}
			case <-time.After(6 * time.Second):
				t.Fatal("device waiter did not terminate")
			}
			if paired {
				select {
				case code := <-admin:
					if code != http.StatusForbidden {
						t.Fatal("waiting admin reused paired admission", code)
					}
				case <-time.After(6 * time.Second):
					t.Fatal("Control waiter did not terminate")
				}
			}
			n := 0
			if paired {
				n = 1
			}
			trialCompactionCounts(t, 0, 0, 1, n, 1+n)
		})
	}
}

func TestLocalTrialAdmissionCompactionSkipsLockedRowsAndBoundsEachBatch(t *testing.T) {
	f := newTrialAdmissionFixture(t)
	f.witness(t)
	firstID := f.request.WitnessID
	firstExpiry := trialCompactionExpiry(t, f)
	f.offset.Add(firstExpiry.Add(time.Millisecond).Sub(f.now()).Nanoseconds())
	f.request.TrialID = identity.Hash([]byte("synthetic second retained witness"))
	raw := f.witnessBody(t, f.request, f.requestID)
	if got := f.deviceCall(t, "POST", trialWitnessPath, raw, f.n.f.phone, true); got.Code != http.StatusOK {
		t.Fatal("second exact device witness", got.Code)
	}
	var maxExpiry int64
	if err := fixtureOwner.QueryRow(`SELECT max(until_ms) FROM managed_local_trial_witnesses`).Scan(&maxExpiry); err != nil {
		t.Fatal(err)
	}
	cutoff := time.UnixMilli(maxExpiry).Add(localtrial.MinAdmissionRetention)
	hold, err := fixtureOwner.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer hold.Rollback()
	if _, err = hold.Exec(`SELECT id FROM managed_local_trial_witnesses WHERE id=$1 FOR UPDATE`, firstID); err != nil {
		t.Fatal(err)
	}
	if got := trialCompact(t, cutoff, 1); got.Witnesses != 1 || got.Admissions != 0 {
		t.Fatal("did not skip locked first row")
	}
	trialCompactionCounts(t, 1, 0, 1, 0, 1)
	if got := trialCompact(t, cutoff, 64); got.Witnesses != 0 {
		t.Fatal("locked row was removed")
	}
	if err := hold.Rollback(); err != nil {
		t.Fatal(err)
	}
	if got := trialCompact(t, cutoff, 1); got.Witnesses != 1 {
		t.Fatal("released row remained")
	}
	trialCompactionCounts(t, 0, 0, 2, 0, 2)
}

func TestLocalTrialAdmissionCompactionRequiresActualOwnerAndImmutablePrivateTombstones(t *testing.T) {
	f := newTrialAdmissionFixture(t)
	f.witness(t)
	trialAdmissionView(t, f.call(t))
	cutoff := trialCompactionExpiry(t, f).Add(localtrial.MinAdmissionRetention)
	for _, db := range []*sql.DB{fixtureControl, fixtureDevice, fixtureSigner, fixtureSourceWorker} {
		if _, err := localtrial.MaintainAdmissions(t.Context(), db, cutoff, localtrial.MinAdmissionRetention, 1); !errors.Is(err, localtrial.ErrMaintenanceDenied) {
			t.Fatal("runtime role became maintenance owner", err)
		}
		for _, table := range []string{"managed_local_trial_witness_tombstones", "managed_local_trial_admission_tombstones"} {
			var raw bool
			if err := db.QueryRow(`SELECT has_table_privilege(current_user,$1,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER') OR has_any_column_privilege(current_user,$1,'SELECT,INSERT,UPDATE,REFERENCES')`, table).Scan(&raw); err != nil || raw {
				t.Fatal("raw tombstone grants", err)
			}
		}
	}
	trialCompact(t, cutoff, 1)
	for _, table := range []string{"managed_local_trial_witness_tombstones", "managed_local_trial_admission_tombstones"} {
		for _, statement := range []string{"UPDATE " + table + " SET until_ms=until_ms+1", "DELETE FROM " + table} {
			_, err := fixtureOwner.Exec(statement)
			state, ok := err.(interface{ SQLState() string })
			if !ok || state.SQLState() != "23505" {
				t.Fatal("first tombstone was mutable")
			}
		}
	}
	trialCompactionCounts(t, 0, 0, 1, 1, 2)
}

// A disposable owner-only opaque custody sentinel proves exclusion, not
// CONFIG admission/signing. No production provider is installed.
func trialCompactionCustodySentinel(t *testing.T, f *trialAdmissionFixture) []byte {
	t.Helper()
	stored := bytes.Repeat([]byte{0x31}, 29)
	if _, err := fixtureOwner.Exec(`INSERT INTO managed_local_trial_config_retentions
 (id,trial_id,actor,owner,device,incarnation,scope,scope_hash,ciphertext,ciphertext_hash,created_at_ms,trial_until_ms,restore_until_ms,authority_until_ms,retained_at_ms,audit_id)
 SELECT a.id,w.trial_id,a.actor,w.owner,w.device,a.incarnation,$1,$2,$3,$4,w.requested_at_ms,w.requested_at_ms+30000,w.requested_at_ms+40000,w.requested_at_ms+20000,w.requested_at_ms,a.audit_id
 FROM managed_local_trial_admissions a JOIN managed_local_trial_witnesses w ON w.id=a.witness_id WHERE w.id=$5`, []byte("synthetic opaque scope"), identity.Hash([]byte("synthetic opaque scope")), stored, identity.Hash(stored), f.request.WitnessID); err != nil {
		t.Fatal(err)
	}
	return stored
}

func TestLocalTrialAdmissionCompactionDoesNotTouchCONFIGCustodyOrRepairOriginalAudit(t *testing.T) {
	for _, name := range []string{"custody", "late_custody", "audit"} {
		t.Run(name, func(t *testing.T) {
			f := newTrialAdmissionFixture(t)
			f.witness(t)
			trialAdmissionView(t, f.call(t))
			expiry := trialCompactionExpiry(t, f)
			if name == "audit" {
				if _, err := fixtureOwner.Exec(`UPDATE catalog_audit SET after_hash=$1 WHERE action='configuration.local-trial.witness'`, identity.Hash([]byte("synthetic broken lineage"))); err != nil {
					t.Fatal(err)
				}
				if _, err := localtrial.MaintainAdmissions(t.Context(), fixtureOwner, expiry.Add(localtrial.MinAdmissionRetention), localtrial.MinAdmissionRetention, 1); !errors.Is(err, localtrial.ErrMaintenanceUnavailable) {
					t.Fatal("broken original audit silently compacted", err)
				}
			} else {
				var stored []byte
				if name == "late_custody" {
					hold, err := fixtureOwner.BeginTx(t.Context(), nil)
					if err != nil {
						t.Fatal(err)
					}
					defer hold.Rollback()
					if _, err = hold.Exec(`SELECT id FROM managed_local_trial_admissions WHERE witness_id=$1 FOR UPDATE`, f.request.WitnessID); err != nil {
						t.Fatal(err)
					}
					type outcome struct {
						summary localtrial.AdmissionMaintenanceSummary
						err     error
					}
					done := make(chan outcome, 1)
					go func() {
						summary, err := localtrial.MaintainAdmissions(t.Context(), fixtureOwner, expiry.Add(localtrial.MinAdmissionRetention), localtrial.MinAdmissionRetention, 1)
						done <- outcome{summary, err}
					}()
					// The candidate snapshot excluded custody and its witness is now locked;
					// compaction is actually waiting for the original child row.
					waitTrialCompactionLock(t, "owner", "transactionid")
					stored = trialCompactionCustodySentinel(t, f)
					if err := hold.Rollback(); err != nil {
						t.Fatal(err)
					}
					select {
					case got := <-done:
						if got.err != nil || got.summary.Witnesses != 0 || got.summary.Admissions != 0 {
							t.Fatal("late custody link was compacted", got.err)
						}
					case <-time.After(6 * time.Second):
						t.Fatal("custody recheck did not finish")
					}
				} else {
					stored = trialCompactionCustodySentinel(t, f)
					if got := trialCompact(t, expiry.Add(localtrial.MinAdmissionRetention), 1); got.Witnesses != 0 || got.Admissions != 0 {
						t.Fatal("CONFIG-linked trial compacted")
					}
				}
				var after []byte
				if err := fixtureOwner.QueryRow(`SELECT ciphertext FROM managed_local_trial_config_retentions WHERE trial_id=$1`, f.request.TrialID).Scan(&after); err != nil || !bytes.Equal(stored, after) {
					t.Fatal("CONFIG custody changed", err)
				}
			}
			trialCompactionCounts(t, 1, 1, 0, 0, 0)
		})
	}
	t.Run("expired_config_first", func(t *testing.T) {
		// Existing synthetic authority fixture, actual restricted CONFIG SQL path.
		// It is not a claim that admission-to-CONFIG wiring has been installed.
		f := newSQLTrialRetentionFixture(t)
		tx, err := fixtureSigner.BeginTx(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		raw, err := f.port.RetainFirst(t.Context(), tx, f.f.authority.a, bytes.Repeat([]byte{0x31}, 29), time.UnixMilli(f.f.authority.a.TrialUntilMs))
		if err == nil || len(raw) != 0 {
			t.Fatal("new first CONFIG retention accepted at expiry")
		}
		if err := tx.Rollback(); err != nil {
			t.Fatal(err)
		}
		f.counts(t, 0, 0, 0)
	})
}
