//go:build postgres

package deviceprovisioning

import (
	"context"
	"crypto/ecdsa"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/localtrial"
	"github.com/nd4y/syn443-control-plane/internal/policy"
)

// Fixture-only private read. No CONFIG opener, ciphertext, candidate body or
// signing key is available here. The admission is independently supplied.
func readProjectedTrial(t *testing.T, a LocalTrialConfigAdmission, roots map[string]*ecdsa.PublicKey, now time.Time) LocalTrialPolicySnapshot {
	t.Helper()
	s := LocalTrialPolicySnapshot{Admission: a}
	var candidate, trialHash string
	err := fixtureOwner.QueryRowContext(t.Context(), `SELECT p.candidate_hash,p.trial_hash,p.artifact_hash,p.approval_until_ms,
 c.compact,c.compact_hash,q.before_hash,q.after_hash,
 (SELECT count(*) FROM catalog_audit WHERE request_id=c.id AND action='configuration.local-trial.approve')
 FROM managed_local_trial_approval_projections p
 JOIN managed_local_trial_config_approvals c ON c.id=p.id AND c.artifact_hash=p.artifact_hash AND c.compact_hash=p.compact_hash
 JOIN catalog_audit q ON q.id=c.audit_id AND q.actor=$2 AND q.target=$3 AND q.request_id=c.id AND q.action='configuration.local-trial.approve'
 JOIN catalog_audit j ON j.id=p.audit_id AND j.actor=$2 AND j.target=$3 AND j.request_id=p.id AND j.action='configuration.local-trial.project'
 AND j.before_hash=p.compact_hash AND j.after_hash=p.trial_hash AND j.outcome='projected'
 WHERE p.id=$1`, a.ID, a.Actor, a.Binding.OwnDevice).Scan(&candidate, &trialHash, &s.ArtifactHash, &s.ApprovalUntilMs,
		&s.Approval.Compact, &s.Approval.Hash, &s.Approval.AuditBefore, &s.Approval.AuditAfter, &s.Approval.AuditCount)
	if err != nil {
		t.Fatal("read private projection and original audit links", err)
	}
	s.Trial = a.trial(candidate)
	if hash, err := localtrial.TrialHash(s.Trial); err != nil || hash != trialHash {
		t.Fatal("projection did not reproduce the original trial", err)
	}
	binding, err := s.binding(a.ID, now)
	if err != nil {
		t.Fatal("independent binding from projection", err)
	}
	at := now.UnixMilli()
	if _, err := policy.VerifyLocalTrialApproval(s.Approval.Compact, s.Trial, binding, localtrial.Window{LowerMs: at, UpperMs: at}, roots); err != nil {
		t.Fatal("independent signature verification without the artifact", err)
	}
	return s
}

func installTrialProjection(t *testing.T, f *sqlTrialRetentionFixture) {
	t.Helper()
	if _, err := fixtureOwner.ExecContext(t.Context(), localTrialProjectionSchema); err != nil {
		t.Fatal("install optional projection after CONFIG custody", err)
	}
	signer, err := NewProjectedLocalTrialConfigSigner(t.Context(), f.f.owner, "trial-config", f.key, f.signer.roots)
	if err != nil {
		t.Fatal("open restricted projected signer", err)
	}
	f.signer = signer
}

func checkTrialProjectionCounts(t *testing.T, want int) {
	t.Helper()
	var rows, audits int
	err := fixtureOwner.QueryRowContext(t.Context(), `SELECT (SELECT count(*) FROM managed_local_trial_approval_projections),
 (SELECT count(*) FROM catalog_audit WHERE action='configuration.local-trial.project')`).Scan(&rows, &audits)
	if err != nil || rows != want || audits != want {
		t.Fatal("projection and audit counts", rows, audits, err)
	}
}

func TestLocalTrialProjectionRollsBackAuditFailureAndChecksExactFirst(t *testing.T) {
	f := newSQLTrialRetentionFixture(t)
	installTrialProjection(t, f)
	if _, err := fixtureOwner.Exec(`CREATE FUNCTION fixture_projection_audit_fail() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN
 IF NEW.action='configuration.local-trial.project' THEN RAISE EXCEPTION 'synthetic audit failure'; END IF; RETURN NEW; END$$;
 CREATE TRIGGER fixture_projection_failure BEFORE INSERT ON catalog_audit FOR EACH ROW EXECUTE FUNCTION fixture_projection_audit_fail()`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := fixtureOwner.Exec(`DROP TRIGGER IF EXISTS fixture_projection_failure ON catalog_audit; DROP FUNCTION IF EXISTS fixture_projection_audit_fail()`); err != nil {
			t.Error(err)
		}
	})
	if got, err := f.approve(t); err == nil || got != (LocalTrialSignedApproval{}) {
		t.Fatal("required projection audit failure released a signature")
	}
	f.counts(t, 0, 0, 0)
	checkTrialProjectionCounts(t, 0)
	if _, err := fixtureOwner.Exec(`DROP TRIGGER fixture_projection_failure ON catalog_audit`); err != nil {
		t.Fatal(err)
	}
	first, err := f.approve(t)
	if err != nil {
		t.Fatal("project first signed CONFIG record", err)
	}
	a := f.f.authority.a
	now := f.f.n.f.now.Add(time.Second).Add(time.Since(f.started))
	s := readProjectedTrial(t, a, f.signer.roots, now)
	if first.Trial != s.Trial || first.Compact != s.Approval.Compact {
		t.Fatal("independent reconstruction changed signed inputs")
	}
	if _, err := fixtureOwner.Exec(localTrialProjectionSchema); err != nil {
		t.Fatal("reinstall with existing projection", err)
	}
	f.signer.key.D.SetInt64(0)
	if again, err := f.approve(t); err != nil || again != first {
		t.Fatal("retry attempted to replace the signature", err)
	}
	for _, mutate := range []func(*LocalTrialPolicySnapshot){
		func(p *LocalTrialPolicySnapshot) { p.Trial.CandidateContentHash = strings.Repeat("a", 64) },
		func(p *LocalTrialPolicySnapshot) { p.ApprovalUntilMs-- },
		func(p *LocalTrialPolicySnapshot) {
			p.Approval.AuditBefore = identity.Hash([]byte("different artifact"))
		},
		func(p *LocalTrialPolicySnapshot) {
			p.Approval.Compact += "x"
			p.Approval.Hash = identity.Hash([]byte(p.Approval.Compact))
			p.Approval.AuditAfter = p.Approval.Hash
		},
	} {
		other := s
		mutate(&other)
		if err := checkFixtureProjection(t, other, true, now); err == nil {
			t.Fatal("conflicting projection accepted")
		}
	}
	if err := checkFixtureProjection(t, s, false, time.UnixMilli(s.ApprovalUntilMs)); err == nil {
		t.Fatal("expired projection accepted")
	}
	if err := checkFixtureProjection(t, s, false, now); err != nil {
		t.Fatal("original projection unavailable", err)
	}
	if _, err := fixtureOwner.Exec(`UPDATE managed_local_trial_approval_projections SET candidate_hash=repeat('a',64)`); err == nil {
		t.Fatal("mutable projection")
	}
	if _, err := fixtureOwner.Exec(`UPDATE catalog_audit SET after_hash='fixture-corruption' WHERE action='configuration.local-trial.project'`); err != nil {
		t.Fatal(err)
	}
	if got, err := f.approve(t); err == nil || got != (LocalTrialSignedApproval{}) {
		t.Fatal("corrupt audit released a signature")
	}
	f.counts(t, 1, 1, 2)
	checkTrialProjectionCounts(t, 1)
	f.f.unchanged(t)
}

func checkFixtureProjection(t *testing.T, s LocalTrialPolicySnapshot, create bool, at time.Time) error {
	t.Helper()
	tx, err := fixtureSigner.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	return projectLocalTrialApproval(t.Context(), tx, s.Admission, s.Trial, s.Approval, s.ApprovalUntilMs, create, at)
}

func TestLocalTrialProjectionNeverBackfillsExistingApproval(t *testing.T) {
	f := newSQLTrialRetentionFixture(t)
	first, err := f.approve(t)
	if err != nil {
		t.Fatal("legacy first approval", err)
	}
	installTrialProjection(t, f)
	if got, err := f.approve(t); err == nil || got != (LocalTrialSignedApproval{}) {
		t.Fatal("legacy approval without projection adopted")
	}
	a := f.f.authority.a
	s := LocalTrialPolicySnapshot{Admission: a, Trial: first.Trial}
	err = fixtureOwner.QueryRow(`SELECT c.compact,c.compact_hash,c.artifact_hash,least(p.expires_at_ms,$2::bigint)
 FROM managed_local_trial_config_approvals c JOIN managed_configuration_previews p ON p.id=$3 WHERE c.id=$1`,
		a.ID, a.TrialUntilMs, a.PreviewID).Scan(&s.Approval.Compact, &s.Approval.Hash, &s.Approval.AuditBefore, &s.ApprovalUntilMs)
	if err != nil {
		t.Fatal("recover synthetic legacy receipt", err)
	}
	s.Approval.AuditAfter, s.Approval.AuditCount = s.Approval.Hash, 1
	if err := checkFixtureProjection(t, s, true, f.f.n.f.now.Add(2*time.Second)); err == nil {
		t.Fatal("explicit create adopted a legacy approval")
	}
	f.counts(t, 1, 1, 2)
	checkTrialProjectionCounts(t, 0)
}

func TestLocalTrialProjectionConfinesNewCapabilityToPublisher(t *testing.T) {
	f := newSQLTrialRetentionFixture(t)
	installTrialProjection(t, f)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := NewProjectedLocalTrialConfigSigner(ctx, f.f.owner, "trial-config", f.key, f.signer.roots); err == nil {
		t.Fatal("canceled role preflight accepted")
	}
	other := *f.f.owner
	other.retention = f.f.retention
	if _, err := NewProjectedLocalTrialConfigSigner(t.Context(), &other, "trial-config", f.key, f.signer.roots); err == nil {
		t.Fatal("non-SQL retention accepted")
	}
	for name, db := range map[string]*sql.DB{"control": fixtureControl, "device": fixtureDevice, "publisher": fixtureSigner, "source": fixtureSourceWorker} {
		t.Run(name, func(t *testing.T) {
			var call, raw bool
			err := db.QueryRow(`SELECT has_function_privilege(current_user,'public.managed_local_trial_project(bytea,text,text,text,text,bigint,boolean,bigint)','EXECUTE'),
 has_table_privilege(current_user,'public.managed_local_trial_approval_projections','SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
 OR has_any_column_privilege(current_user,'public.managed_local_trial_approval_projections','SELECT,INSERT,UPDATE,REFERENCES')`).Scan(&call, &raw)
			if err != nil || raw || call != (name == "publisher") {
				t.Fatal("restricted role privilege mismatch", err)
			}
			for _, query := range []string{localTrialProjectionSchema, `SELECT candidate_hash FROM managed_local_trial_approval_projections`,
				`SELECT managed_local_trial_project(NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL)`} {
				_, err := db.Exec(query)
				var pg *pgconn.PgError
				if !errors.As(err, &pg) || pg.Code != "42501" {
					t.Fatal("invalid arguments, raw or owner call available", err)
				}
			}
		})
	}
}
