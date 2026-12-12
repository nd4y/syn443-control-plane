//go:build postgres

package deviceprovisioning

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/localtrial"
)

func installTrialPolicyClock(t *testing.T) {
	t.Helper()
	for _, ddl := range LocalTrialPolicyClockOwnerDefinitions() {
		if _, err := fixtureOwner.ExecContext(t.Context(), ddl); err != nil {
			t.Fatal("install optional read-only POLICY clock", err)
		}
	}
}

func checkTrialPolicyClock(ctx context.Context, db *sql.DB, m localTrialAdmissionMetadata, p localTrialClockPolicy, plan localTrialClockPlan, anchor time.Time) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = lockLocalTrialPolicyClockPlan(ctx, tx, m, p, plan, anchor); err != nil {
		return err
	}
	return tx.Commit()
}

func TestLocalTrialPolicyClockRejectsMissingWithoutBackfill(t *testing.T) {
	f, m := newTrialClockFixture(t)
	installTrialPolicyClock(t)
	p := trialClockPolicyForTest(1, 30000, 10000)
	before := joinedTrialOrdinarySnapshot(t, m.device)
	var account int64
	var audits int
	if err := fixtureOwner.QueryRow(`SELECT least(valid_until,9007199254740)*1000,(SELECT count(*) FROM catalog_audit)
 FROM identity_accounts WHERE owner=$1`, m.owner).Scan(&account, &audits); err != nil {
		t.Fatal(err)
	}
	expected := localTrialClockPlan{created: m.requestedAt, trialUntil: m.requestedAt + p.trialMs,
		restoreUntil: m.requestedAt + p.trialMs + p.reserveMs, trialAuthority: m.until, accountUntil: account, offlineUntil: m.baselineOffline,
		policyHash: p.hash, snapshotHash: identity.Hash(localTrialClockSnapshot(m))}
	if !validLocalTrialPolicyClock(m, p, expected, f.now()) {
		t.Fatal("synthetic expectation must reach SQL")
	}
	assertCount := func(want int) {
		t.Helper()
		var rows, after int
		err := fixtureOwner.QueryRow(`SELECT count(*),(SELECT count(*) FROM catalog_audit)
 FROM managed_local_trial_clocks WHERE admission_id=$1`, m.admission).Scan(&rows, &after)
		if err != nil || rows != want || after != audits || joinedTrialOrdinarySnapshot(t, m.device) != before {
			t.Fatal("POLICY check altered clock, audit count or ordinary publication", err)
		}
	}
	denyMissing := func() {
		t.Helper()
		if checkTrialPolicyClock(t.Context(), fixtureSigner, m, p, expected, f.now()) == nil {
			t.Fatal("missing first clock authorized")
		}
		assertCount(0)
	}
	denyMissing()
	first, err := trialClockCommit(t.Context(), fixtureSigner, m, p, f.now())
	if err != nil || first != expected {
		t.Fatal("create exact first via CONFIG", err)
	}
	installTrialPolicyClock(t)
	for range 2 {
		if err := checkTrialPolicyClock(t.Context(), fixtureSigner, m, p, expected, f.now()); err != nil {
			t.Fatal("valid original plan rejected", err)
		}
		f.offset.Add(int64(time.Second))
	}
	assertCount(1)
	if _, err := fixtureOwner.Exec(`DELETE FROM managed_local_trial_clocks WHERE admission_id=$1`, m.admission); err != nil {
		t.Fatal(err)
	}
	denyMissing()
}

func TestLocalTrialPolicyClockDetectsChangedAdmissionOrCeilings(t *testing.T) {
	for _, name := range []string{"policy", "duration", "snapshot", "account", "account-shrunk", "generation", "floor", "acl", "epoch", "proof"} {
		t.Run(name, func(t *testing.T) {
			f, m := newTrialClockFixture(t)
			installTrialPolicyClock(t)
			p := trialClockPolicyForTest(7, 30000, 10000)
			plan, err := trialClockCommit(t.Context(), fixtureSigner, m, p, f.now())
			if err != nil {
				t.Fatal("install original first", err)
			}
			if err = checkTrialPolicyClock(t.Context(), fixtureSigner, m, p, plan, f.now()); err != nil {
				t.Fatal("positive control", err)
			}
			// For substituted inputs keep the Go projection internally valid.
			// For SQL changes keep the entire original caller input unchanged.
			switch name {
			case "policy":
				p = trialClockPolicyForTest(8, 30000, 10000)
				plan.policyHash = p.hash
			case "duration":
				p = trialClockPolicyForTest(7, 31000, 10000)
				plan.policyHash = p.hash
				plan.trialUntil += 1000
				plan.restoreUntil += 1000
			case "snapshot":
				m.lineageHash = identity.Hash([]byte("different lineage"))
				plan.snapshotHash = identity.Hash(localTrialClockSnapshot(m))
			case "account":
				plan.accountUntil -= 1000
			case "account-shrunk":
				_, err = fixtureOwner.Exec(`UPDATE identity_accounts SET valid_until=$2 WHERE owner=$1`, m.owner, plan.restoreUntil/1000)
			case "generation":
				_, err = fixtureOwner.Exec(`UPDATE identity_sessions SET generation=generation+1 WHERE device=$1`, m.device)
			case "floor":
				_, err = fixtureOwner.Exec(`UPDATE managed_support_status_device_floors SET floor=floor+1 WHERE device=$1`, m.device)
			case "acl":
				_, err = fixtureOwner.Exec(`UPDATE catalog_acl SET expires=expires+1 WHERE actor=$1 AND action=$2 AND target_kind='device' AND target_id=$3`, m.actor, localtrial.Action, m.device)
			case "epoch":
				m.epoch++
				plan.snapshotHash = identity.Hash(localTrialClockSnapshot(m))
			case "proof":
				_, err = fixtureOwner.Exec(`DELETE FROM managed_local_trial_admission_proofs WHERE admission_id=$1`, m.admission)
			}
			if err != nil || !validLocalTrialPolicyClock(m, p, plan, f.now()) {
				t.Fatal("invalid fixture transition before SQL", err)
			}
			if checkTrialPolicyClock(t.Context(), fixtureSigner, m, p, plan, f.now()) == nil {
				t.Fatal("authority or original clock change accepted")
			}
		})
	}
}

func TestLocalTrialPolicyClockRechecksDeadlineAfterRowLock(t *testing.T) {
	f, m := newTrialClockFixture(t)
	installTrialPolicyClock(t)
	p := trialClockPolicyForTest(1, 30000, 10000)
	ctx := t.Context()
	plan, err := trialClockCommit(ctx, fixtureSigner, m, p, f.now())
	if err != nil {
		t.Fatal(err)
	}
	anchor := time.UnixMilli(plan.trialUntil - 900)
	if err := checkTrialPolicyClock(ctx, fixtureSigner, m, p, plan, anchor); err != nil {
		t.Fatal("pre-lock positive control", err)
	}
	hold, err := fixtureOwner.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer hold.Rollback()
	var locked bool
	if err = hold.QueryRowContext(ctx, `SELECT true FROM managed_local_trial_clocks WHERE admission_id=$1 FOR UPDATE`, m.admission).Scan(&locked); err != nil || !locked {
		t.Fatal("hold only the original clock row", err)
	}
	tx, err := fixtureSigner.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	var pid int
	if err = tx.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- lockLocalTrialPolicyClockPlan(ctx, tx, m, p, plan, anchor) }()
	blocked := false
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if err = fixtureOwner.QueryRowContext(ctx, `SELECT cardinality(pg_blocking_pids($1))>0`, pid).Scan(&blocked); err != nil {
			t.Fatal(err)
		}
		if blocked {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !blocked {
		t.Fatal("no original-plan row contention observed")
	}
	time.Sleep(time.Second)
	if err = hold.Commit(); err != nil {
		t.Fatal(err)
	}
	select {
	case err = <-done:
		if err == nil || ctx.Err() != nil {
			t.Fatal("late lock extended trial or aborted test", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("POLICY clock waiter did not return")
	}
}

func TestLocalTrialPolicyClockOnlyGrantsPublisherVerification(t *testing.T) {
	f, m := newTrialClockFixture(t)
	installTrialPolicyClock(t)
	p := trialClockPolicyForTest(1, 30000, 10000)
	plan, err := trialClockCommit(t.Context(), fixtureSigner, m, p, f.now())
	if err != nil {
		t.Fatal(err)
	}
	for name, db := range map[string]*sql.DB{"device": fixtureDevice, "control": fixtureControl, "source": fixtureSourceWorker, "publisher": fixtureSigner} {
		t.Run(name, func(t *testing.T) {
			var raw, execute bool
			err := db.QueryRowContext(t.Context(), `SELECT has_table_privilege(current_user,'public.managed_local_trial_clocks','SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
 OR has_any_column_privilege(current_user,'public.managed_local_trial_clocks','SELECT,INSERT,UPDATE,REFERENCES'),
 has_function_privilege(current_user,'public.managed_local_trial_policy_clock(text,bigint,bigint,text,text,bigint)','EXECUTE')`).Scan(&raw, &execute)
			if err != nil || raw || execute != (name == "publisher") {
				t.Fatal("unexpected POLICY clock grant", err)
			}
			if err := checkTrialPolicyClock(t.Context(), db, m, p, plan, f.now()); (err == nil) != execute {
				t.Fatal("caller mismatch", err)
			}
			for _, q := range []string{localTrialPolicyClockSchema, `SELECT snapshot FROM managed_local_trial_clocks`} {
				_, err := db.ExecContext(t.Context(), q)
				var pg *pgconn.PgError
				if !errors.As(err, &pg) || pg.Code != "42501" {
					t.Fatal("expected owner-only operation", err)
				}
			}
		})
	}
	if checkTrialPolicyClock(t.Context(), fixtureOwner, m, p, plan, f.now()) == nil {
		t.Fatal("owner cannot act as publisher")
	}
	if _, err := fixtureOwner.Exec(`GRANT SELECT(snapshot) ON managed_local_trial_clocks TO syn443_identity_publisher`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := fixtureOwner.Exec(`REVOKE SELECT(snapshot) ON managed_local_trial_clocks FROM syn443_identity_publisher`); err != nil {
			t.Error(err)
		}
	})
	if checkTrialPolicyClock(t.Context(), fixtureSigner, m, p, plan, f.now()) == nil {
		t.Fatal("publisher with raw read grant accepted")
	}
}
