//go:build postgres

package deviceprovisioning

import (
	"bytes"
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
)

func newTrialClockFixture(t *testing.T) (*trialAdmissionFixture, localTrialAdmissionMetadata) {
	t.Helper()
	f := newTrialAdmissionFixture(t)
	f.witness(t)
	first := trialAdmissionView(t, f.call(t))
	s, err := enrollment.NewStore(fixtureSigner, bytes.Repeat([]byte{91}, 32))
	if err != nil {
		t.Fatal(err)
	}
	m, err := readAuthenticatedLocalTrialAdmission(t.Context(), s, f.control.Verifier, f.epoch, f.control.Origin, f.control.AssuranceACR, first.AdmissionID, f.now())
	if err != nil {
		t.Fatal("actual authenticated first metadata", err)
	}
	return f, m
}

func trialClockCommit(ctx context.Context, db *sql.DB, m localTrialAdmissionMetadata, p localTrialClockPolicy, now time.Time) (localTrialClockPlan, error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return localTrialClockPlan{}, err
	}
	defer tx.Rollback()
	got, err := retainLocalTrialClockPlan(ctx, tx, m, p, now)
	if err != nil {
		return localTrialClockPlan{}, err
	}
	if err = tx.Commit(); err != nil {
		return localTrialClockPlan{}, err
	}
	return got, nil
}

func TestLocalTrialClockSQLRetainsFirstExactAuthenticatedPlanWithoutRefresh(t *testing.T) {
	f, m := newTrialClockFixture(t)
	p := trialClockPolicyForTest(7, 30000, 10000)
	first, err := trialClockCommit(t.Context(), fixtureSigner, m, p, f.now())
	if err != nil {
		t.Fatal(err)
	}
	f.offset.Add(int64(time.Second))
	again, err := trialClockCommit(t.Context(), fixtureSigner, m, p, f.now())
	if err != nil || again != first {
		t.Fatal("retry changed first clock", err)
	}
	if first.created != m.requestedAt || first.trialUntil != m.requestedAt+30000 || first.restoreUntil != m.requestedAt+40000 {
		t.Fatal("clock used capture time")
	}
	if _, err = trialClockCommit(t.Context(), fixtureSigner, m, trialClockPolicyForTest(8, 30000, 10000), f.now()); err == nil {
		t.Fatal("policy rotation overwrote original")
	}
	var n int
	if err = fixtureOwner.QueryRow(`SELECT count(*) FROM managed_local_trial_clocks WHERE admission_id=$1`, m.admission).Scan(&n); err != nil || n != 1 {
		t.Fatal("first cardinality", err)
	}
}

func TestLocalTrialClockSQLSerializesConcurrentFirstWithoutShareUpgrade(t *testing.T) {
	f, m := newTrialClockFixture(t)
	p := trialClockPolicyForTest(1, 30000, 10000)
	tx, err := fixtureSigner.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	first, err := retainLocalTrialClockPlan(t.Context(), tx, m, p, f.now())
	if err != nil {
		t.Fatal(err)
	}
	type result struct {
		p localTrialClockPlan
		e error
	}
	done := make(chan result, 1)
	go func() { v, e := trialClockCommit(t.Context(), fixtureSigner, m, p, f.now()); done <- result{v, e} }()
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-done:
		if got.e != nil || got.p != first {
			t.Fatal("concurrent first changed", got.e)
		}
	case <-time.After(6 * time.Second):
		t.Fatal("concurrent first blocked")
	}
}

func TestLocalTrialClockSQLRejectsForeignProofLineagePreviewAndCurrentHolder(t *testing.T) {
	for _, name := range []string{"receipt", "lineage", "preview", "requested", "session"} {
		t.Run(name, func(t *testing.T) {
			f, m := newTrialClockFixture(t)
			switch name {
			case "receipt":
				m.receiptHash = m.bodyHash
			case "lineage":
				m.lineageHash = m.bodyHash
			case "preview":
				m.previewHash = m.bodyHash
			case "requested":
				m.requestedAt++
			case "session":
				if _, err := fixtureOwner.Exec(`UPDATE identity_sessions SET generation=generation+1 WHERE device=$1`, m.device); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := trialClockCommit(t.Context(), fixtureSigner, m, trialClockPolicyForTest(1, 30000, 10000), f.now()); err == nil {
				t.Fatal("foreign or changed original accepted")
			}
		})
	}
}

func TestLocalTrialClockSQLSeparatesShortTrialAndOrdinaryRestoreCutoffs(t *testing.T) {
	// Restoration may legitimately outlive the short trial-action authority.
	// It still needs the independent ordinary account and witnessed offline caps.
	{
		f, m := newTrialClockFixture(t)
		p, err := trialClockCommit(t.Context(), fixtureSigner, m, trialClockPolicyForTest(1, 120000, 120000), f.now())
		if err != nil || p.restoreUntil <= p.trialAuthority || p.restoreUntil >= p.accountUntil || p.restoreUntil >= p.offlineUntil {
			t.Fatal("restore borrowed trial cutoff", err)
		}
	}
	for _, name := range []string{"trial", "account", "offline", "expired"} {
		t.Run(name, func(t *testing.T) {
			f, m := newTrialClockFixture(t)
			p := trialClockPolicyForTest(1, 30000, 10000)
			switch name {
			case "trial":
				m.until = m.requestedAt + 30000
			case "account":
				if _, err := fixtureOwner.Exec(`UPDATE identity_accounts SET valid_until=$2 WHERE owner=$1`, m.owner, (m.requestedAt+40000)/1000); err != nil {
					t.Fatal(err)
				}
			case "offline":
				m.baselineOffline = m.requestedAt + 40000
			case "expired":
				f.offset.Add(int64(31 * time.Second))
			}
			if _, err := trialClockCommit(t.Context(), fixtureSigner, m, p, f.now()); err == nil {
				t.Fatal("cutoff accepted")
			}
		})
	}
}

func TestLocalTrialClockSQLRechecksOriginalAnchorAfterContendedInsert(t *testing.T) {
	f, m := newTrialClockFixture(t)
	p := trialClockPolicyForTest(1, 30000, 10000)
	hold, err := fixtureSigner.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer hold.Rollback()
	first, err := retainLocalTrialClockPlan(t.Context(), hold, m, p, f.now())
	if err != nil {
		t.Fatal(err)
	}
	conn, err := fixtureSigner.Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	var pid int
	if err = conn.QueryRowContext(t.Context(), `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	tx, err := conn.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	done := make(chan error, 1)
	go func() {
		_, e := retainLocalTrialClockPlan(t.Context(), tx, m, p, time.UnixMilli(first.trialUntil-500))
		done <- e
	}()
	blocked := false
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if err = fixtureOwner.QueryRow(`SELECT cardinality(pg_blocking_pids($1))>0`, pid).Scan(&blocked); err != nil {
			t.Fatal(err)
		}
		if blocked {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !blocked {
		t.Fatal("did not observe unique-first contention")
	}
	time.Sleep(600 * time.Millisecond)
	if err = hold.Commit(); err != nil {
		t.Fatal(err)
	}
	select {
	case err = <-done:
		if err == nil {
			t.Fatal("lock wait refreshed or ignored original clock")
		}
	case <-time.After(6 * time.Second):
		t.Fatal("bounded waiter did not leave")
	}
}

func TestLocalTrialClockSQLCancellationRollsBackUncommittedFirst(t *testing.T) {
	f, m := newTrialClockFixture(t)
	ctx, cancel := context.WithCancel(t.Context())
	tx, err := fixtureSigner.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err = retainLocalTrialClockPlan(ctx, tx, m, trialClockPolicyForTest(1, 30000, 10000), f.now()); err != nil {
		t.Fatal(err)
	}
	cancel()
	if err = tx.Commit(); err == nil {
		t.Fatal("cancelled first committed")
	}
	if _, err = trialClockCommit(t.Context(), fixtureSigner, m, trialClockPolicyForTest(2, 30000, 10000), f.now()); err != nil {
		t.Fatal("rollback left first clock", err)
	}
}

func TestLocalTrialClockSQLExposesOnlyFixedPublisherPortAndOwnerUpgrade(t *testing.T) {
	f, m := newTrialClockFixture(t)
	for _, role := range []string{"syn443_identity_api", "syn443_control_api", "syn443_source_worker", "syn443_identity_publisher"} {
		var raw, execute bool
		err := fixtureOwner.QueryRow(`SELECT has_table_privilege($1,'public.managed_local_trial_clocks','SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER') OR has_any_column_privilege($1,'public.managed_local_trial_clocks','SELECT,INSERT,UPDATE,REFERENCES'),has_function_privilege($1,'public.managed_local_trial_clock_first(bytea,bytea,text,bigint,bigint)','EXECUTE')`, role).Scan(&raw, &execute)
		if err != nil || raw || execute != (role == "syn443_identity_publisher") {
			t.Fatal("clock role surface", role, err)
		}
	}
	if _, err := trialClockCommit(t.Context(), fixtureOwner, m, trialClockPolicyForTest(1, 30000, 10000), f.now()); err == nil {
		t.Fatal("owner bypassed runtime role")
	}
	for _, definition := range LocalTrialAdmissionOwnerDefinitions() {
		if _, err := fixtureOwner.Exec(definition); err != nil {
			t.Fatal("repeat owner upgrade", err)
		}
	}
}
