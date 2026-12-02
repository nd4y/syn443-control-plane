//go:build postgres

package deviceprovisioning

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/nd4y/syn443-control-plane/internal/identity"
)

type sqlTrialRetentionFixture struct {
	f       *localTrialConfigFixture
	port    *SQLLocalTrialConfigRetention
	signer  *LocalTrialConfigSigner
	key     *ecdsa.PrivateKey
	started time.Time
}

func newSQLTrialRetentionFixture(t *testing.T) *sqlTrialRetentionFixture {
	t.Helper()
	f := newLocalTrialConfigFixture(t)
	if _, err := fixtureOwner.Exec(localTrialConfigRetentionSchema); err != nil {
		t.Fatal("explicit owner custody install", err)
	}
	a := &f.authority.a
	if _, err := fixtureOwner.Exec(`INSERT INTO catalog_acl(actor,action,target_kind,target_id,expires)
 VALUES($1,$2,'device',$3,$4)`, a.Actor, a.Action, a.Binding.OwnDevice, f.n.f.now.Add(3*time.Minute).Unix()); err != nil {
		t.Fatal("separate synthetic exact trial grant", err)
	}
	if err := fixtureOwner.QueryRow(`SELECT incarnation FROM managed_local_trial_config_incarnations
 WHERE actor=$1 AND action=$2 AND target_kind='device' AND target_id=$3`, a.Actor, a.Action, a.Binding.OwnDevice).Scan(&a.GrantIncarnation); err != nil {
		t.Fatal(err)
	}
	// Preserve the fixture's explicit non-production authority capability. The
	// durable incarnation replaces only its synthetic integer, not MFA/ownership.
	if _, err := fixtureOwner.Exec(`UPDATE fixture_local_trial_authority SET incarnation=$2 WHERE id=$1`, a.ID, a.GrantIncarnation); err != nil {
		t.Fatal(err)
	}
	port, err := NewSQLLocalTrialConfigRetention(t.Context(), f.publisher.Store.DB)
	if err != nil {
		t.Fatal("real restricted publisher custody", err)
	}
	f.owner.retention = port
	key := trialOwnerKey(t)
	signer, err := NewLocalTrialConfigSigner(f.owner, port, "trial-config", key, map[string]*ecdsa.PublicKey{"trial-config": &key.PublicKey})
	if err != nil {
		t.Fatal(err)
	}
	return &sqlTrialRetentionFixture{f, port, signer, key, time.Now()}
}

func (f *sqlTrialRetentionFixture) approve(t *testing.T) (LocalTrialSignedApproval, error) {
	t.Helper()
	return f.signer.Approve(t.Context(), f.f.authority.a.ID, f.f.n.f.now.Add(time.Second).Add(time.Since(f.started)))
}
func (f *sqlTrialRetentionFixture) counts(t *testing.T, wantRetained, wantApproved, wantAudit int) {
	t.Helper()
	var retained, approved, audits int
	if err := fixtureOwner.QueryRow(`SELECT (SELECT count(*) FROM managed_local_trial_config_retentions),
 (SELECT count(*) FROM managed_local_trial_config_approvals),
 (SELECT count(*) FROM catalog_audit WHERE action IN('configuration.local-trial.retain','configuration.local-trial.approve'))`).Scan(&retained, &approved, &audits); err != nil || retained != wantRetained || approved != wantApproved || audits != wantAudit {
		t.Fatal("exact first custody/audit counts", retained, approved, audits, err)
	}
}
func (f *sqlTrialRetentionFixture) ciphertext(t *testing.T) []byte {
	t.Helper()
	var raw []byte
	if err := fixtureOwner.QueryRow(`SELECT ciphertext FROM managed_local_trial_config_retentions WHERE id=$1`, f.f.authority.a.ID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	return raw
}
func (f *sqlTrialRetentionFixture) load(t *testing.T, a LocalTrialConfigAdmission, at time.Time) error {
	t.Helper()
	tx, err := fixtureSigner.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	_, err = f.port.LoadFirst(t.Context(), tx, a, at)
	return err
}

func TestLocalTrialSQLRetentionJoinsActualCompilerAndKeepsFirstWithoutResigning(t *testing.T) {
	f := newSQLTrialRetentionFixture(t)
	first, err := f.approve(t)
	if err != nil || first.Compact == "" {
		t.Fatal("actual compiler and CONFIG signer", err)
	}
	sealed := f.ciphertext(t)
	defer clear(sealed)
	plain, err := f.f.publisher.Store.Open(sealed, localTrialConfigAAD(f.f.authority.a.ID))
	defer clear(plain)
	if err != nil || !bytes.Contains(plain, []byte("Candidate")) || bytes.Contains(sealed, []byte("proxy.example.invalid")) {
		t.Fatal("sealed real compiled artifact", err)
	}
	// Retry may verify, but cannot use a destroyed private signing scalar.
	f.signer.key.D.SetInt64(0)
	again, err := f.approve(t)
	if err != nil || again != first {
		t.Fatal("first compact changed or re-signed", err)
	}
	stored := f.ciphertext(t)
	defer clear(stored)
	if !bytes.Equal(sealed, stored) {
		t.Fatal("first randomized encryption replaced")
	}
	f.counts(t, 1, 1, 2)
	f.f.unchanged(t)
}

func TestLocalTrialSQLRetentionRejectsScopeAndIdentityCollisions(t *testing.T) {
	f := newSQLTrialRetentionFixture(t)
	if _, err := f.approve(t); err != nil {
		t.Fatal(err)
	}
	sealed := f.ciphertext(t)
	defer clear(sealed)
	for name, change := range map[string]func(*LocalTrialConfigAdmission){
		"owner": func(a *LocalTrialConfigAdmission) { a.Owner += "-foreign" },
		"actor": func(a *LocalTrialConfigAdmission) { a.Actor = identity.Hash([]byte("foreign trial actor")) },
		"time": func(a *LocalTrialConfigAdmission) {
			a.CreatedAtMs += 1000
			a.TrialUntilMs += 1000
			a.RestoreUntilMs += 1000
		},
		"same trial different admission": func(a *LocalTrialConfigAdmission) { a.ID = identity.Hash([]byte("different admission same trial")) },
	} {
		t.Run(name, func(t *testing.T) {
			a := f.f.authority.a
			change(&a)
			tx, err := fixtureSigner.BeginTx(t.Context(), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			if _, err = f.port.RetainFirst(t.Context(), tx, a, sealed, f.f.n.f.now.Add(2*time.Second)); err == nil {
				t.Fatal("foreign first custody accepted")
			}
		})
	}
	f.counts(t, 1, 1, 2)
}

func TestLocalTrialSQLRetentionDoesNotAdoptDroppedAndRegrantedACL(t *testing.T) {
	f := newSQLTrialRetentionFixture(t)
	if _, err := f.approve(t); err != nil {
		t.Fatal(err)
	}
	a := f.f.authority.a
	if _, err := fixtureOwner.Exec(`DELETE FROM catalog_acl WHERE actor=$1 AND action=$2 AND target_kind='device' AND target_id=$3`, a.Actor, a.Action, a.Binding.OwnDevice); err != nil {
		t.Fatal(err)
	}
	if f.load(t, a, f.f.n.f.now.Add(2*time.Second)) == nil {
		t.Fatal("withdrawn exact grant read first bytes")
	}
	if _, err := fixtureOwner.Exec(`INSERT INTO catalog_acl(actor,action,target_kind,target_id,expires) VALUES($1,$2,'device',$3,$4)`, a.Actor, a.Action, a.Binding.OwnDevice, f.f.n.f.now.Add(3*time.Minute).Unix()); err != nil {
		t.Fatal(err)
	}
	if f.load(t, a, f.f.n.f.now.Add(2*time.Second)) == nil {
		t.Fatal("regrant revived original authority")
	}
	if err := fixtureOwner.QueryRow(`SELECT incarnation FROM managed_local_trial_config_incarnations WHERE actor=$1 AND action=$2 AND target_id=$3`, a.Actor, a.Action, a.Binding.OwnDevice).Scan(&a.GrantIncarnation); err != nil {
		t.Fatal(err)
	}
	if f.load(t, a, f.f.n.f.now.Add(2*time.Second)) == nil {
		t.Fatal("fresh incarnation adopted original fingerprint")
	}
	f.counts(t, 1, 1, 2)
}

func TestLocalTrialSQLRetentionEnforcesOriginalTrialPreviewAndRestoreCutoffs(t *testing.T) {
	f := newSQLTrialRetentionFixture(t)
	if _, err := f.approve(t); err != nil {
		t.Fatal(err)
	}
	a := f.f.authority.a
	for _, at := range []int64{a.TrialUntilMs, a.RestoreUntilMs, a.RestoreUntilMs + 1000} {
		if f.load(t, a, time.UnixMilli(at)) == nil {
			t.Fatal("exclusive original cutoff ignored")
		}
	}
	var cutoff, restore int64
	if err := fixtureOwner.QueryRow(`SELECT authority_until_ms,restore_until_ms FROM managed_local_trial_config_retentions WHERE id=$1`, a.ID).Scan(&cutoff, &restore); err != nil || cutoff > a.TrialUntilMs || restore != a.RestoreUntilMs {
		t.Fatal("immutable visibility bounds", err)
	}
	if _, err := fixtureOwner.Exec(`UPDATE identity_accounts SET valid_until=$2 WHERE owner=$1`, a.Owner, f.f.n.f.now.Add(time.Second).Unix()); err != nil {
		t.Fatal(err)
	}
	if f.load(t, a, f.f.n.f.now.Add(2*time.Second)) == nil {
		t.Fatal("expired principal retained access")
	}
	f.counts(t, 1, 1, 2)
}

func TestLocalTrialSQLRetentionRollsBackRequiredAuditAndRejectsBrokenCustody(t *testing.T) {
	f := newSQLTrialRetentionFixture(t)
	if _, err := fixtureOwner.Exec(`CREATE FUNCTION fixture_trial_audit_fail() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN
 IF NEW.action='configuration.local-trial.approve' THEN RAISE EXCEPTION 'fixture audit denied'; END IF; RETURN NEW; END$$;
 CREATE TRIGGER fixture_trial_audit_failure BEFORE INSERT ON catalog_audit FOR EACH ROW EXECUTE FUNCTION fixture_trial_audit_fail()`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		fixtureOwner.Exec(`DROP TRIGGER IF EXISTS fixture_trial_audit_failure ON catalog_audit;DROP FUNCTION IF EXISTS fixture_trial_audit_fail()`)
	})
	if _, err := f.approve(t); err == nil {
		t.Fatal("missing required approval audit accepted")
	}
	f.counts(t, 0, 0, 0)
	if _, err := fixtureOwner.Exec(`DROP TRIGGER fixture_trial_audit_failure ON catalog_audit`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.approve(t); err != nil {
		t.Fatal(err)
	}
	if _, err := fixtureOwner.Exec(`UPDATE catalog_audit SET after_hash='fixture-corruption' WHERE action='configuration.local-trial.approve'`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.approve(t); err == nil {
		t.Fatal("privileged fixture audit corruption accepted")
	}
	f.counts(t, 1, 1, 2)
}

func TestLocalTrialSQLRetentionSerializesConcurrentFirstAndPreservesRollback(t *testing.T) {
	f := newSQLTrialRetentionFixture(t)
	a := f.f.authority.a
	first := bytes.Repeat([]byte{1}, 29)
	other := bytes.Repeat([]byte{2}, 29)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	tx, err := fixtureSigner.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err = f.port.RetainFirst(ctx, tx, a, first, f.f.n.f.now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	type outcome struct {
		raw []byte
		err error
	}
	started := make(chan int, 1)
	done := make(chan outcome, 1)
	go func() {
		second, e := fixtureSigner.BeginTx(ctx, nil)
		if e != nil {
			started <- 0
			done <- outcome{nil, e}
			return
		}
		defer second.Rollback()
		var pid int
		if e = second.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&pid); e != nil {
			started <- 0
			done <- outcome{nil, e}
			return
		}
		started <- pid
		raw, e := f.port.RetainFirst(ctx, second, a, other, f.f.n.f.now.Add(time.Second))
		if e == nil {
			e = second.Commit()
		}
		done <- outcome{raw, e}
	}()
	pid := <-started
	if pid == 0 {
		t.Fatal("second transaction failed", (<-done).err)
	}
	// The owner observes the actual queued second SQL call, not just a goroutine.
	for {
		var waiting bool
		if err = fixtureOwner.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM pg_locks WHERE pid=$1 AND locktype='advisory' AND NOT granted)`, pid).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("second first-writer never blocked")
		case <-time.After(time.Millisecond):
		}
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	result := <-done
	defer clear(result.raw)
	if result.err != nil || !bytes.Equal(result.raw, first) {
		t.Fatal("concurrent writer replaced first", result.err)
	}
	f.counts(t, 1, 0, 1)
	// An explicit caller rollback never publishes its staged first record/audit.
	a.ID = identity.Hash([]byte("rolled back trial"))
	a.Binding.TrialID = identity.Hash([]byte("rolled back trial identity"))
	rollback, err := fixtureSigner.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.port.RetainFirst(ctx, rollback, a, other, f.f.n.f.now.Add(time.Second)); err != nil {
		rollback.Rollback()
		t.Fatal(err)
	}
	if err = rollback.Rollback(); err != nil {
		t.Fatal(err)
	}
	f.counts(t, 1, 0, 1)
}

func TestLocalTrialSQLRetentionCountsDispatchDelayFromTransactionAnchor(t *testing.T) {
	f := newSQLTrialRetentionFixture(t)
	if _, err := f.approve(t); err != nil {
		t.Fatal(err)
	}
	a := f.f.authority.a
	tx, err := fixtureSigner.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	anchor := time.UnixMilli(a.TrialUntilMs - 10)
	// A deterministic server-side delay precedes function entry. A per-function
	// fresh start would wrongly return the compact; BEGIN-anchored time rejects it.
	if _, err = tx.ExecContext(t.Context(), `SELECT pg_sleep(0.025)`); err != nil {
		t.Fatal(err)
	}
	if _, err = f.port.LoadFirst(t.Context(), tx, a, anchor); err == nil {
		t.Fatal("pre-dispatch time omitted")
	}
	f.counts(t, 1, 1, 2)
}

func TestLocalTrialSQLRetentionExposesOnlyThreePublisherCalls(t *testing.T) {
	f := newSQLTrialRetentionFixture(t)
	for name, db := range map[string]*sql.DB{"control": fixtureControl, "device": fixtureDevice, "publisher": fixtureSigner, "source": fixtureSourceWorker} {
		t.Run(name, func(t *testing.T) {
			var current, session string
			if err := db.QueryRow(`SELECT current_user,session_user`).Scan(&current, &session); err != nil || current != session || current == "" {
				t.Fatal("actual restricted login", err)
			}
			for _, query := range []string{`SELECT ciphertext FROM managed_local_trial_config_retentions`, `SELECT compact FROM managed_local_trial_config_approvals`,
				`SELECT incarnation FROM managed_local_trial_config_incarnations`, `SELECT nextval('managed_local_trial_config_incarnation_sequence')`,
				`SELECT managed_local_trial_config_lock(NULL,1)`, localTrialConfigRetentionSchema} {
				_, err := db.Exec(query)
				var pg *pgconn.PgError
				if !errors.As(err, &pg) || pg.Code != "42501" {
					t.Fatal("raw/owner capability reachable", err)
				}
			}
			if name != "publisher" {
				if _, err := NewSQLLocalTrialConfigRetention(t.Context(), db); err == nil {
					t.Fatal("foreign role installed provider")
				}
				for _, query := range []string{`SELECT managed_local_trial_config_retain(NULL,NULL,1)`, `SELECT * FROM managed_local_trial_config_load(NULL,1)`, `SELECT * FROM managed_local_trial_config_record(NULL,NULL,NULL,1)`} {
					_, err := db.Exec(query)
					var pg *pgconn.PgError
					if !errors.As(err, &pg) || pg.Code != "42501" {
						t.Fatal("foreign role EXECUTE", err)
					}
				}
			}
		})
	}
	if _, err := f.approve(t); err != nil {
		t.Fatal("fixed publisher calls unavailable", err)
	}
	f.counts(t, 1, 1, 2)
}
