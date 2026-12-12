//go:build postgres

package deviceprovisioning

import (
	"context"
	"crypto/ecdsa"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/localtrial"
	"github.com/nd4y/syn443-control-plane/internal/policy"
)

// The existing projection fixture owns the transaction. Only these two test
// tables extend it. The real catalog audit sequence supplies distinct IDs.
type pgCustodyStore struct {
	LocalTrialPolicyProjectionStore
	writes      int
	omitAudit   bool
	afterInsert func()
}

func (s *pgCustodyStore) LockPolicyPermit(ctx context.Context, tx *sql.Tx, a LocalTrialConfigAdmission, _ LocalTrialPolicyProjection, _ time.Time) (LocalTrialPolicyPermitRecord, error) {
	var record LocalTrialPolicyPermitRecord
	// Protect absence as well as a present first record across the transaction.
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('fixture-policy/'||$1::text,0))`, a.ID); err != nil {
		return record, err
	}
	var count int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM catalog_audit WHERE request_id=$1
 AND action='configuration.local-trial.issue' AND service_actor=current_user`, a.ID).Scan(&count); err != nil {
		return record, err
	}
	first, audit := &record.First, &record.Audit
	err := tx.QueryRowContext(ctx, `SELECT compact,compact_hash FROM fixture_policy_permits WHERE id=$1 FOR SHARE`, a.ID).
		Scan(&first.Compact, &first.Hash)
	if errors.Is(err, sql.ErrNoRows) && count == 0 {
		return LocalTrialPolicyPermitRecord{}, nil
	}
	if err != nil {
		return LocalTrialPolicyPermitRecord{}, err
	}
	err = tx.QueryRowContext(ctx, `SELECT q.id,q.actor,q.action,q.target,q.request_id,q.outcome,q.before_hash,q.after_hash
 FROM fixture_policy_issues i JOIN catalog_audit q ON q.id=i.audit_id
 WHERE i.id=$1 AND q.service_actor=current_user FOR SHARE OF i,q`, a.ID).
		Scan(&audit.ID, &audit.Actor, &audit.Action, &audit.Target, &audit.RequestID, &audit.Outcome, &audit.BeforeHash, &audit.AfterHash)
	if errors.Is(err, sql.ErrNoRows) {
		// Deliberately pass a partial row to exercise the owner's readback fence.
		return record, nil
	}
	if err != nil {
		return LocalTrialPolicyPermitRecord{}, err
	}
	audit.Count = count
	first.AuditBefore, first.AuditAfter, first.AuditCount = audit.BeforeHash, audit.AfterHash, count
	return record, nil
}

func (s *pgCustodyStore) PutFirstPolicyPermit(ctx context.Context, tx *sql.Tx, a LocalTrialConfigAdmission, projection LocalTrialPolicyProjection, row LocalTrialFirstCompact, anchor time.Time) error {
	s.writes++
	result, err := tx.ExecContext(ctx, `INSERT INTO fixture_policy_permits(id,compact,compact_hash)
 VALUES($1,$2,$3) ON CONFLICT(id) DO NOTHING`, a.ID, row.Compact, row.Hash)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil || n == 0 || s.omitAudit {
		return err
	}
	var auditID int64
	err = tx.QueryRowContext(ctx, `INSERT INTO catalog_audit(actor,action,target,request_id,observed_at,before_hash,after_hash,outcome)
 VALUES($1,'configuration.local-trial.issue',$2,$3,$4,$5,$6,'issued') RETURNING id`,
		a.Actor, a.Binding.OwnDevice, a.ID, anchor.Unix(), projection.CompactHash, row.Hash).Scan(&auditID)
	if err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO fixture_policy_issues(id,audit_id) VALUES($1,$2)`, a.ID, auditID); err != nil {
		return err
	}
	if s.afterInsert != nil {
		s.afterInsert()
	}
	return nil
}

type pgCustodyFixture struct {
	issuer    *LocalTrialPolicyIssuer
	authority *fixturePolicyAuthority
	store     *pgCustodyStore
	approval  LocalTrialSignedApproval
	now       time.Time
	ordinary  string
}

func pgCustodySetup(t *testing.T) *pgCustodyFixture {
	t.Helper()
	reader, authority, _, approval, now := fixturePolicyReader(t)
	_, err := fixtureOwner.ExecContext(t.Context(), `CREATE TABLE fixture_policy_permits(
 id text PRIMARY KEY REFERENCES managed_local_trial_approval_projections(id),
 compact text NOT NULL,compact_hash text NOT NULL);
 CREATE TABLE fixture_policy_issues(id text PRIMARY KEY REFERENCES fixture_policy_permits(id),
 audit_id bigint NOT NULL UNIQUE REFERENCES catalog_audit(id))`)
	if err != nil {
		t.Fatal("install disposable permit custody", err)
	}
	t.Cleanup(func() {
		if _, err := fixtureOwner.Exec(`DROP TABLE fixture_policy_issues,fixture_policy_permits`); err != nil {
			t.Error("clean up disposable permit custody", err)
		}
	})
	store := &pgCustodyStore{LocalTrialPolicyProjectionStore: reader.store}
	reader.store = store
	key := trialOwnerKey(t)
	roots := map[string]*ecdsa.PublicKey{"trial-policy": &key.PublicKey}
	owner, err := NewLocalTrialPolicyCustody(reader, roots)
	if err != nil {
		t.Fatal("construct real POLICY custody", err)
	}
	issuer, err := NewLocalTrialPolicyIssuer(owner, "trial-policy", key, reader.roots, roots)
	if err != nil {
		t.Fatal("construct real issuer", err)
	}
	return &pgCustodyFixture{issuer, authority, store, approval, now, joinedTrialOrdinarySnapshot(t, authority.admission.Binding.OwnDevice)}
}

func (f *pgCustodyFixture) check(t *testing.T, want int) {
	t.Helper()
	var permits, links, audits int
	err := fixtureOwner.QueryRowContext(t.Context(), `SELECT (SELECT count(*) FROM fixture_policy_permits),
 (SELECT count(*) FROM fixture_policy_issues),(SELECT count(*) FROM catalog_audit WHERE action='configuration.local-trial.issue')`).
		Scan(&permits, &links, &audits)
	if err != nil || permits != want || links != want || audits != want {
		t.Fatal("unexpected permit, link or issue audit count", permits, links, audits, err)
	}
	checkTrialProjectionCounts(t, 1)
	if joinedTrialOrdinarySnapshot(t, f.authority.admission.Binding.OwnDevice) != f.ordinary {
		t.Fatal("local permit changed ordinary publication, activation or assignment")
	}
}

func (f *pgCustodyFixture) reject(t *testing.T) {
	t.Helper()
	if got, err := f.issuer.Issue(t.Context(), f.authority.admission.ID, f.now.Add(time.Second)); err == nil || got != "" {
		t.Fatal("invalid custody or revoked authority released a permit")
	}
}

func TestLocalTrialPolicyCustodyIssuesOnceAndReplaysFirst(t *testing.T) {
	f := pgCustodySetup(t)
	id := f.authority.admission.ID
	first, err := f.issuer.Issue(t.Context(), id, f.now)
	if err != nil || first == "" || first == f.approval.Compact {
		t.Fatal("issue independent POLICY compact", err)
	}
	f.check(t, 1)
	at := f.now.Add(time.Second)
	snapshot, err := f.issuer.owner.Current(t.Context(), id, at)
	if err != nil || snapshot.Approval.Compact != f.approval.Compact || snapshot.Trial != f.approval.Trial ||
		snapshot.Permit.Compact != first || !snapshot.Permit.valid(identity.Hash([]byte(f.approval.Compact))) {
		t.Fatal("first permit and approval audit links", err)
	}
	binding, err := snapshot.binding(id, at)
	if err != nil {
		t.Fatal(err)
	}
	w := localtrial.Window{LowerMs: at.UnixMilli(), UpperMs: at.UnixMilli()}
	verified, err := policy.VerifyLocalTrialIssuance(first, f.approval.Compact, f.approval.Trial, binding, w, f.issuer.configRoots, f.issuer.policyRoots)
	if err != nil || verified.PermitHash != snapshot.Permit.Hash || verified.ApprovalHash != snapshot.Approval.Hash {
		t.Fatal("verify exact first chain", err)
	}
	// A retry must not sign again, insert a replacement or extend the trial.
	f.issuer.key.D.SetInt64(0)
	again, err := f.issuer.Issue(t.Context(), id, at)
	if err != nil || again != first || f.store.writes != 1 {
		t.Fatal("retry replaced the original permit", err)
	}
	f.check(t, 1)
}

func TestLocalTrialPolicyCustodyRollsBackIncompleteOrRevokedWrite(t *testing.T) {
	f := pgCustodySetup(t)
	f.store.omitAudit = true
	f.reject(t)
	if f.store.writes != 1 {
		t.Fatal("partial first insert was not exercised")
	}
	f.check(t, 0)
	f.store.omitAudit = false
	f.store.afterInsert = func() { f.authority.revoke = true }
	f.reject(t)
	if f.store.writes != 2 || !f.authority.revoke {
		t.Fatal("withdrawal did not occur after both permit and audit writes")
	}
	f.check(t, 0)
	f.store.afterInsert = nil
	f.authority.revoke = false
	if got, err := f.issuer.Issue(t.Context(), f.authority.admission.ID, f.now.Add(2*time.Second)); err != nil || got == "" {
		t.Fatal("rolled-back first attempts blocked a new authorized issuance", err)
	}
	f.check(t, 1)
}

func TestLocalTrialPolicyCustodyRejectsDamagedPermitAndChangedAuthority(t *testing.T) {
	f := pgCustodySetup(t)
	a := f.authority.admission
	first, err := f.issuer.Issue(t.Context(), a.ID, f.now)
	if err != nil || first == "" {
		t.Fatal("initial permit", err)
	}
	// Substitute a genuine CONFIG compact and make the digest links coherent.
	// The purpose and public key must still fail POLICY signature verification.
	replace := func(compact string) {
		t.Helper()
		hash := identity.Hash([]byte(compact))
		if _, err := fixtureOwner.ExecContext(t.Context(), `UPDATE fixture_policy_permits SET compact=$2,compact_hash=$3 WHERE id=$1`, a.ID, compact, hash); err != nil {
			t.Fatal(err)
		}
		if _, err := fixtureOwner.ExecContext(t.Context(), `UPDATE catalog_audit SET after_hash=$2 WHERE id=(SELECT audit_id FROM fixture_policy_issues WHERE id=$1)`, a.ID, hash); err != nil {
			t.Fatal(err)
		}
	}
	replace(f.approval.Compact)
	f.reject(t)
	// Also check a new custody instance. Its empty in-memory pin cannot
	// explain the denial of the foreign-purpose compact.
	reader := f.issuer.owner.(*LocalTrialPolicyCustody).reader
	fresh, err := NewLocalTrialPolicyCustody(reader, f.issuer.policyRoots)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := fresh.Current(t.Context(), a.ID, f.now.Add(time.Second)); err == nil || got != (LocalTrialPolicySnapshot{}) {
		t.Fatal("cold custody accepted a CONFIG signature as a permit")
	}
	replace(first)
	if got, err := fresh.Current(t.Context(), a.ID, f.now.Add(time.Second)); err != nil || got.Permit.Compact != first {
		t.Fatal("cold custody could not verify the original chain", err)
	}
	if got, err := f.issuer.Issue(t.Context(), a.ID, f.now.Add(time.Second)); err != nil || got != first {
		t.Fatal("original signed fixture permit unavailable", err)
	}
	result, err := fixtureOwner.ExecContext(t.Context(), `UPDATE catalog_acl SET expires=expires+1
 WHERE actor=$1 AND action=$2 AND target_kind='device' AND target_id=$3`, a.Actor, a.Action, a.Binding.OwnDevice)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		t.Fatal("replace original exact grant incarnation", err)
	}
	f.reject(t)
	if f.store.writes != 1 {
		t.Fatal("changed authority or damaged receipt caused a replacement")
	}
	f.check(t, 1)
}
