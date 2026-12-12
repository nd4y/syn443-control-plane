//go:build postgres

package deviceprovisioning

import (
	"context"
	"crypto/ecdsa"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/nd4y/syn443-control-plane/internal/configuration"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
)

// Only the authority is synthetic. The publisher can already lock the
// synthetic receipt and the real enrollment; the definer checks the exact ACL,
// its original incarnation, retained artifact and preview in the same tx.
type sqlTrialPolicyAuthority struct {
	*fixturePolicyAuthority
	failAfterWrite bool
}

func (a *sqlTrialPolicyAuthority) LockPolicyAdmission(ctx context.Context, tx *sql.Tx, input LocalTrialConfigAdmission, anchor time.Time) error {
	a.locks++
	if a.revoke || input != a.admission || anchor.UnixMilli() >= input.TrialUntilMs {
		return enrollment.ErrDenied
	}
	var matched bool
	err := tx.QueryRowContext(ctx, `SELECT true FROM fixture_local_trial_authority g
 JOIN identity_devices d ON d.id=g.device AND d.jkt=g.jkt AND d.approved AND d.active
 JOIN identity_accounts x ON x.owner=d.owner AND x.enabled
 WHERE g.id=$1 AND g.permitted AND g.actor=$2 AND g.action=$3 AND g.device=$4 AND g.jkt=$5
 AND g.incarnation=$6 AND g.epoch=$7 AND g.floor=$8 AND d.revision=$9 AND sha256(d.publication)=$10
 AND x.owner=$11 AND x.grant_hash=$12 AND least(x.valid_until,9007199254740)*1000>$13
 FOR SHARE OF g,d,x`, input.ID, input.Actor, input.Action, input.Binding.OwnDevice, input.Binding.KeyThumbprint,
		input.GrantIncarnation, input.Binding.SecurityEpoch, input.Binding.RevocationFloor, input.Binding.BaselinePolicyRevision, a.baseline,
		input.Owner, input.GrantHash, input.RestoreUntilMs).Scan(&matched)
	if err != nil || !matched || (a.failAfterWrite && a.locks == 4) {
		return enrollment.ErrDenied
	}
	return nil
}

type sqlTrialPolicyFixture struct {
	issuer    *LocalTrialPolicyIssuer
	authority *sqlTrialPolicyAuthority
	store     *SQLLocalTrialPolicyStore
	now       time.Time
	ordinary  string
}

func newSQLTrialPolicyFixture(t *testing.T) *sqlTrialPolicyFixture {
	t.Helper()
	source, auth, _, _, now := fixturePolicyReader(t)
	for _, ddl := range LocalTrialPolicyStoreOwnerDefinitions() {
		if _, err := fixtureOwner.ExecContext(t.Context(), ddl); err != nil {
			t.Fatal("install optional policy custody", err)
		}
	}
	store, err := NewSQLLocalTrialPolicyStore(t.Context(), fixtureSigner)
	if err != nil {
		t.Fatal("publisher preflight", err)
	}
	authority := &sqlTrialPolicyAuthority{fixturePolicyAuthority: auth}
	reader, err := NewLocalTrialPolicyReader(auth.admission.ID, authority, store, source.roots)
	if err != nil {
		t.Fatal("restricted approval reader", err)
	}
	key := trialOwnerKey(t)
	roots := map[string]*ecdsa.PublicKey{"trial-policy": &key.PublicKey}
	owner, err := NewLocalTrialPolicyCustody(reader, roots)
	if err != nil {
		t.Fatal("restricted permit owner", err)
	}
	issuer, err := NewLocalTrialPolicyIssuer(owner, "trial-policy", key, reader.roots, roots)
	if err != nil {
		t.Fatal("restricted issuer", err)
	}
	return &sqlTrialPolicyFixture{issuer, authority, store, now, joinedTrialOrdinarySnapshot(t, auth.admission.Binding.OwnDevice)}
}

func (f *sqlTrialPolicyFixture) check(t *testing.T, want int) {
	t.Helper()
	var permits, issues, links int
	err := fixtureOwner.QueryRowContext(t.Context(), `SELECT
 (SELECT count(*) FROM managed_local_trial_policy_permits),
 (SELECT count(*) FROM catalog_audit WHERE action='configuration.local-trial.issue'),
 (SELECT count(*) FROM managed_local_trial_policy_permits f
 JOIN managed_local_trial_approval_projections j ON j.id=f.id AND j.compact_hash=f.approval_hash
 JOIN catalog_audit q ON q.id=f.audit_id AND q.action='configuration.local-trial.issue'
 AND q.request_id=f.id AND q.service_actor=current_user AND q.outcome='issued'
 AND q.before_hash=f.approval_hash AND q.after_hash=f.compact_hash)`).Scan(&permits, &issues, &links)
	if err != nil || permits != want || issues != want || links != want {
		t.Fatal("unexpected permit and audit counts", permits, issues, links, err)
	}
	checkTrialProjectionCounts(t, 1)
	if joinedTrialOrdinarySnapshot(t, f.authority.admission.Binding.OwnDevice) != f.ordinary {
		t.Fatal("trial operation changed ordinary policy or configuration")
	}
}

func (f *sqlTrialPolicyFixture) reject(t *testing.T) {
	t.Helper()
	if got, err := f.issuer.Issue(t.Context(), f.authority.admission.ID, f.now); err == nil || got != "" {
		t.Fatal("unauthorized permit released")
	}
}

func TestLocalTrialPolicyStoreRestrictsPublisherAndRawPrivileges(t *testing.T) {
	f := newSQLTrialPolicyFixture(t)
	for name, db := range map[string]*sql.DB{"owner": fixtureOwner, "publisher": fixtureSigner, "device": fixtureDevice, "control": fixtureControl, "source": fixtureSourceWorker} {
		t.Run(name, func(t *testing.T) {
			store, err := NewSQLLocalTrialPolicyStore(t.Context(), db)
			if (err == nil) != (name == "publisher") || (store != nil) != (name == "publisher") {
				t.Fatal("incorrect admission of SQL login", err)
			}
			if name == "owner" {
				return
			}
			var projection, permit, raw bool
			err = db.QueryRowContext(t.Context(), `SELECT
 has_function_privilege(current_user,'public.managed_local_trial_policy_projection(bytea,bigint)','EXECUTE'),
 has_function_privilege(current_user,'public.managed_local_trial_policy_permit(bytea,bigint,text,text)','EXECUTE'),
 has_table_privilege(current_user,'public.managed_local_trial_policy_permits','SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
 OR has_any_column_privilege(current_user,'public.managed_local_trial_policy_permits','SELECT,INSERT,UPDATE,REFERENCES')`).Scan(&projection, &permit, &raw)
			if err != nil || raw || projection != (name == "publisher") || permit != projection {
				t.Fatal("unexpected grants", err)
			}
			for _, q := range []string{localTrialPolicyStoreSchema, `SELECT compact FROM managed_local_trial_policy_permits`,
				`SELECT * FROM managed_local_trial_policy_projection(NULL,NULL)`,
				`SELECT * FROM managed_local_trial_policy_permit(NULL,NULL,NULL,NULL)`} {
				_, err := db.ExecContext(t.Context(), q)
				var pg *pgconn.PgError
				if !errors.As(err, &pg) || pg.Code != "42501" {
					t.Fatal("expected denied privilege or caller", err)
				}
			}
		})
	}
	// Constructor and a pre-existing pool both have to reject privilege drift.
	if _, err := fixtureOwner.Exec(`GRANT SELECT(compact) ON managed_local_trial_policy_permits TO syn443_identity_publisher`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := fixtureOwner.Exec(`REVOKE SELECT(compact) ON managed_local_trial_policy_permits FROM syn443_identity_publisher`); err != nil {
			t.Error(err)
		}
	})
	if _, err := NewSQLLocalTrialPolicyStore(t.Context(), fixtureSigner); err == nil {
		t.Fatal("raw grant accepted")
	}
	if tx, err := f.store.BeginPolicyRead(t.Context()); err == nil {
		tx.Rollback()
		t.Fatal("pooled role drift accepted")
	}
	scope, err := localTrialRetentionScope(f.authority.admission)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fixtureSigner.Exec(`SELECT * FROM managed_local_trial_policy_projection($1,$2)`, scope, f.now.UnixMilli()); err == nil {
		t.Fatal("direct definer accepted raw grant")
	}
	f.check(t, 0)
}

func TestLocalTrialPolicyStoreIssuesAndReplaysOriginalPermit(t *testing.T) {
	f := newSQLTrialPolicyFixture(t)
	a := f.authority.admission
	first, err := f.issuer.Issue(t.Context(), a.ID, f.now)
	if err != nil || first == "" {
		t.Fatal("issue restricted permit", err)
	}
	f.check(t, 1)
	if _, err := fixtureOwner.Exec(`UPDATE managed_local_trial_policy_permits SET compact=compact`); err == nil {
		t.Fatal("mutable first permit")
	}
	if _, err := fixtureOwner.Exec(localTrialPolicyStoreSchema); err != nil {
		t.Fatal("idempotent owner install", err)
	}
	// A fresh reader has no in-memory first-record pin. Disable signing before
	// the retry so any second issuance fails instead of hiding replacement.
	store, err := NewSQLLocalTrialPolicyStore(t.Context(), fixtureSigner)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := NewLocalTrialPolicyReader(a.ID, f.authority, store, f.issuer.configRoots)
	if err != nil {
		t.Fatal(err)
	}
	owner, err := NewLocalTrialPolicyCustody(reader, f.issuer.policyRoots)
	if err != nil {
		t.Fatal(err)
	}
	f.issuer.owner = owner
	f.issuer.key.D.SetInt64(0)
	got, err := f.issuer.Issue(t.Context(), a.ID, f.now.Add(time.Second))
	if err != nil || got != first {
		t.Fatal("cold replay lost first permit", err)
	}
	snapshot, err := owner.Current(t.Context(), a.ID, f.now.Add(2*time.Second))
	if err != nil || snapshot.Permit.Compact != first || !snapshot.Permit.valid(snapshot.Approval.Hash) {
		t.Fatal("missing verified first audit link", err)
	}
	f.check(t, 1)
}

func TestLocalTrialPolicyStoreRejectsStaleScopeAndCorruptAudits(t *testing.T) {
	f := newSQLTrialPolicyFixture(t)
	a := f.authority.admission
	started := time.Now()
	first, err := f.issuer.Issue(t.Context(), a.ID, f.now)
	if err != nil || first == "" {
		t.Fatal("first permit", err)
	}
	// Issuance includes time spent reading the approval. All corruption
	// checks must use a window in which the original permit is valid.
	f.now = f.now.Add(time.Since(started) + time.Second)
	if got, err := f.issuer.Issue(t.Context(), a.ID, f.now); err != nil || got != first {
		t.Fatal("original permit not valid at replay time", err)
	}
	wrong := a
	different, err := configuration.PreviewCapabilitiesHash([]string{"ssh", "socks"})
	if err != nil || different == a.CapabilitiesHash {
		t.Fatal("distinct capability set required", err)
	}
	wrong.CapabilitiesHash = different
	if _, err := localTrialRetentionScope(wrong); err != nil {
		t.Fatal("test scope must reach the DB fence", err)
	}
	for _, input := range []struct {
		a  LocalTrialConfigAdmission
		at time.Time
	}{
		{wrong, f.now}, {a, time.UnixMilli(a.TrialUntilMs)}, {a, time.UnixMilli(a.CreatedAtMs - 1)},
	} {
		tx, err := f.store.BeginPolicyRead(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		got, err := f.store.LockPolicyProjection(t.Context(), tx, input.a, input.at)
		_ = tx.Rollback()
		if err == nil || got != (LocalTrialPolicyProjection{}) {
			t.Fatal("changed scope or out-of-window projection exposed")
		}
	}
	if _, err := fixtureOwner.Exec(`UPDATE catalog_audit SET service_actor='other-service' WHERE action='configuration.local-trial.issue'`); err != nil {
		t.Fatal(err)
	}
	f.reject(t)
	if _, err := fixtureOwner.Exec(`UPDATE catalog_audit SET service_actor=current_user WHERE action='configuration.local-trial.issue';
 UPDATE catalog_audit SET after_hash='changed' WHERE action='configuration.local-trial.project'`); err != nil {
		t.Fatal(err)
	}
	f.reject(t)
	if _, err := fixtureOwner.Exec(`UPDATE catalog_audit q SET after_hash=j.trial_hash FROM managed_local_trial_approval_projections j WHERE q.id=j.audit_id`); err != nil {
		t.Fatal(err)
	}
	if got, err := f.issuer.Issue(t.Context(), a.ID, f.now); err != nil || got != first {
		t.Fatal("restored exact audit failed", err)
	}
	if _, err := fixtureOwner.Exec(`UPDATE catalog_acl SET expires=expires+1 WHERE actor=$1 AND action=$2 AND target_kind='device' AND target_id=$3`, a.Actor, a.Action, a.Binding.OwnDevice); err != nil {
		t.Fatal(err)
	}
	f.reject(t)
	f.check(t, 1)
}

func TestLocalTrialPolicyStoreRollsBackMissingAuditAndLateAuthority(t *testing.T) {
	f := newSQLTrialPolicyFixture(t)
	if _, err := fixtureOwner.Exec(`CREATE FUNCTION fixture_drop_trial_issue() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
 IF NEW.action='configuration.local-trial.issue' THEN RETURN NULL; END IF; RETURN NEW; END$$;
 CREATE TRIGGER fixture_drop_trial_issue BEFORE INSERT ON catalog_audit FOR EACH ROW EXECUTE FUNCTION fixture_drop_trial_issue()`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := fixtureOwner.Exec(`DROP TRIGGER IF EXISTS fixture_drop_trial_issue ON catalog_audit; DROP FUNCTION IF EXISTS fixture_drop_trial_issue()`); err != nil {
			t.Error(err)
		}
	})
	f.reject(t)
	f.check(t, 0)
	if _, err := fixtureOwner.Exec(`DROP TRIGGER fixture_drop_trial_issue ON catalog_audit`); err != nil {
		t.Fatal(err)
	}
	f.authority.locks = 0
	f.authority.failAfterWrite = true
	f.reject(t)
	if f.authority.locks != 4 {
		t.Fatal("did not reach the final authority fence after writing")
	}
	f.check(t, 0)
	f.authority.failAfterWrite = false
	if _, err := f.issuer.Issue(t.Context(), f.authority.admission.ID, f.now); err != nil {
		t.Fatal("retry after rollback", err)
	}
	f.check(t, 1)
	if _, err := fixtureOwner.Exec(`DELETE FROM managed_local_trial_policy_permits`); err != nil {
		t.Fatal(err)
	}
	// Even an unpinned direct lookup must reject an orphan audit, without
	// silently creating a replacement in the now empty slot.
	scope, err := localTrialRetentionScope(f.authority.admission)
	if err != nil {
		t.Fatal(err)
	}
	var hash string
	if err := fixtureOwner.QueryRow(`SELECT compact_hash FROM managed_local_trial_approval_projections`).Scan(&hash); err != nil {
		t.Fatal(err)
	}
	if _, err := fixtureSigner.Exec(`SELECT * FROM managed_local_trial_policy_permit($1,$2,$3,NULL)`, scope, f.now.UnixMilli(), hash); err == nil {
		t.Fatal("orphan issue audit treated as empty slot")
	}
}
