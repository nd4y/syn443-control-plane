//go:build postgres

package deviceprovisioning

import (
	"context"
	"crypto/ecdsa"
	"database/sql"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/localtrial"
	"github.com/nd4y/syn443-control-plane/internal/policy"
)

// Disposable same-transaction custody/audit adapter. This does not install
// production SQL or stand in for real original MFA/device receipt verification.
type trialApprovalRetentionFixture struct {
	reads       int
	beforeLoad  func(int) error
	afterRecord func()
}

func (r *trialApprovalRetentionFixture) LoadFirst(ctx context.Context, tx *sql.Tx, a LocalTrialConfigAdmission, _ time.Time) (LocalTrialFirstCompact, error) {
	r.reads++
	if r.beforeLoad != nil {
		if e := r.beforeLoad(r.reads); e != nil {
			return LocalTrialFirstCompact{}, e
		}
	}
	var row LocalTrialFirstCompact
	err := tx.QueryRowContext(ctx, `SELECT p.compact,p.hash,COALESCE(q.before_hash,''),COALESCE(q.after_hash,''),
 CASE WHEN q.actor=$2 AND q.device=$5 AND q.action='configuration.local-trial.approve' THEN 1 ELSE 0 END
 FROM fixture_local_trial_approvals p LEFT JOIN fixture_local_trial_approval_audit q ON q.id=p.id
 WHERE p.id=$1 AND p.actor=$2 AND p.owner=$3 AND p.incarnation=$4`, a.ID, a.Actor, a.Owner, a.GrantIncarnation, a.Binding.OwnDevice).
		Scan(&row.Compact, &row.Hash, &row.AuditBefore, &row.AuditAfter, &row.AuditCount)
	if err == sql.ErrNoRows {
		return LocalTrialFirstCompact{}, nil
	}
	return row, err
}
func (r *trialApprovalRetentionFixture) RecordFirst(ctx context.Context, tx *sql.Tx, a LocalTrialConfigAdmission, row LocalTrialFirstCompact, anchor time.Time) (LocalTrialFirstCompact, error) {
	result, err := tx.ExecContext(ctx, `INSERT INTO fixture_local_trial_approvals(id,actor,owner,incarnation,compact,hash)
 VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(id) DO NOTHING`, a.ID, a.Actor, a.Owner, a.GrantIncarnation, row.Compact, row.Hash)
	if err != nil {
		return LocalTrialFirstCompact{}, err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return LocalTrialFirstCompact{}, err
	}
	if count == 1 {
		_, err = tx.ExecContext(ctx, `INSERT INTO fixture_local_trial_approval_audit(id,actor,device,action,before_hash,after_hash)
 VALUES($1,$2,$3,'configuration.local-trial.approve',$4,$5)`, a.ID, a.Actor, a.Binding.OwnDevice, row.AuditBefore, row.Hash)
		if err != nil {
			return LocalTrialFirstCompact{}, err
		}
	}
	if r.afterRecord != nil {
		r.afterRecord()
	}
	return r.LoadFirst(ctx, tx, a, anchor)
}

type signedTrialFixture struct {
	f       *localTrialConfigFixture
	port    *trialApprovalRetentionFixture
	signer  *LocalTrialConfigSigner
	key     *ecdsa.PrivateKey
	started time.Time
}

func newSignedTrialFixture(t *testing.T) *signedTrialFixture {
	t.Helper()
	f := newLocalTrialConfigFixture(t)
	_, err := fixtureOwner.Exec(`CREATE TABLE fixture_local_trial_approvals(id text PRIMARY KEY REFERENCES fixture_local_trial_retention(id),actor text NOT NULL,owner text NOT NULL,incarnation bigint NOT NULL,compact text NOT NULL,hash text NOT NULL);
 CREATE TABLE fixture_local_trial_approval_audit(id text PRIMARY KEY REFERENCES fixture_local_trial_approvals(id),actor text NOT NULL,device text NOT NULL,action text NOT NULL,before_hash text NOT NULL,after_hash text NOT NULL);
 REVOKE ALL ON fixture_local_trial_approvals,fixture_local_trial_approval_audit FROM PUBLIC;
 GRANT SELECT,INSERT ON fixture_local_trial_approvals,fixture_local_trial_approval_audit TO syn443_identity_publisher`)
	if err != nil {
		t.Fatal("disposable approval custody", err)
	}
	t.Cleanup(func() {
		if _, e := fixtureOwner.Exec(`DROP TABLE fixture_local_trial_approval_audit,fixture_local_trial_approvals`); e != nil {
			t.Error("approval fixture cleanup", e)
		}
	})
	key := trialOwnerKey(t)
	port := &trialApprovalRetentionFixture{}
	signer, err := NewLocalTrialConfigSigner(f.owner, port, "trial-config", key, map[string]*ecdsa.PublicKey{"trial-config": &key.PublicKey})
	if err != nil {
		t.Fatal("actual CONFIG signer", err)
	}
	return &signedTrialFixture{f, port, signer, key, time.Now()}
}
func (f *signedTrialFixture) now() time.Time {
	return f.f.n.f.now.Add(time.Second).Add(time.Since(f.started))
}
func (f *signedTrialFixture) approve(t *testing.T) (LocalTrialSignedApproval, error) {
	t.Helper()
	return f.signer.Approve(t.Context(), f.f.authority.a.ID, f.now())
}
func (f *signedTrialFixture) counts(t *testing.T) (int, int) {
	t.Helper()
	var approvals, audits int
	if e := fixtureOwner.QueryRow(`SELECT (SELECT count(*) FROM fixture_local_trial_approvals),(SELECT count(*) FROM fixture_local_trial_approval_audit)`).Scan(&approvals, &audits); e != nil {
		t.Fatal(e)
	}
	return approvals, audits
}
func (f *signedTrialFixture) snapshot(t *testing.T, approved LocalTrialSignedApproval) LocalTrialPolicySnapshot {
	t.Helper()
	a := f.f.authority.a
	var cipher []byte
	var expires int64
	if e := fixtureOwner.QueryRow(`SELECT r.body,p.expires_at_ms FROM fixture_local_trial_retention r JOIN managed_configuration_previews p ON p.id=$2 WHERE r.id=$1`, a.ID, a.PreviewID).Scan(&cipher, &expires); e != nil {
		t.Fatal(e)
	}
	defer clear(cipher)
	raw, e := f.f.publisher.Store.Open(cipher, localTrialConfigAAD(a.ID))
	if e != nil {
		t.Fatal(e)
	}
	defer clear(raw)
	tx, e := f.f.publisher.Store.DB.BeginTx(t.Context(), nil)
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback()
	row, e := f.port.LoadFirst(t.Context(), tx, a, f.now())
	if e != nil {
		t.Fatal(e)
	}
	return LocalTrialPolicySnapshot{Admission: a, Trial: approved.Trial, ArtifactHash: identity.Hash(raw), ApprovalUntilMs: min(expires, a.TrialUntilMs), Approval: row}
}
func TestLocalTrialSignedConfigActualCompilerAndPolicyUseDistinctFirstCompacts(t *testing.T) {
	f := newSignedTrialFixture(t)
	first, err := f.approve(t)
	if err != nil || first.Compact == "" {
		t.Fatal("signed actual compilation", err)
	}
	state := f.snapshot(t, first)
	owner := &trialPolicyOwnerFixture{snapshot: state}
	key := trialOwnerKey(t)
	issuer, err := NewLocalTrialPolicyIssuer(owner, "trial-policy", key, map[string]*ecdsa.PublicKey{"trial-config": &f.key.PublicKey}, map[string]*ecdsa.PublicKey{"trial-policy": &key.PublicKey})
	if err != nil {
		t.Fatal(err)
	}
	at := f.now()
	permit, err := issuer.Issue(t.Context(), state.Admission.ID, at)
	if err != nil {
		t.Fatal("independent POLICY component", err)
	}
	at = f.now()
	binding, err := state.binding(state.Admission.ID, at)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = policy.VerifyLocalTrialIssuance(permit, first.Compact, first.Trial, binding, localtrial.Window{LowerMs: at.UnixMilli(), UpperMs: at.UnixMilli()}, issuer.configRoots, issuer.policyRoots); err != nil {
		t.Fatal("actual CONFIG/POLICY signature chain", err)
	}
	f.signer.key.D.SetInt64(0)
	again, err := f.approve(t)
	if err != nil || again != first {
		t.Fatal("CONFIG retry signed or renewed", err)
	}
	a, n := f.counts(t)
	if a != 1 || n != 1 || owner.commits != 1 || owner.audits != 1 {
		t.Fatal("first record/audit duplication")
	}
	f.f.unchanged(t)
}
func TestLocalTrialSignedConfigRollbackKeepsArtifactApprovalAndAuditAtomic(t *testing.T) {
	for _, kind := range []string{"cancel", "authority"} {
		t.Run(kind, func(t *testing.T) {
			f := newSignedTrialFixture(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			f.port.afterRecord = func() {
				if kind == "cancel" {
					cancel()
				} else {
					f.f.authority.a.GrantIncarnation++
				}
			}
			v, err := f.signer.Approve(ctx, f.f.authority.a.ID, f.now())
			a, n := f.counts(t)
			if err == nil || v != (LocalTrialSignedApproval{}) || f.f.count(t) != 0 || a != 0 || n != 0 {
				t.Fatal("partial signed CONFIG commit")
			}
		})
	}
}
func TestLocalTrialSignedConfigSuppressesLateCommitAndRetriesExactOriginal(t *testing.T) {
	f := newSignedTrialFixture(t)
	f.port.beforeLoad = func(n int) error {
		if n == 3 {
			return enrollment.ErrUnavailable
		}
		return nil
	}
	v, err := f.approve(t)
	a, n := f.counts(t)
	if err == nil || v != (LocalTrialSignedApproval{}) || a != 1 || n != 1 {
		t.Fatal("late commit falsely reported")
	}
	var retained string
	if e := fixtureOwner.QueryRow(`SELECT compact FROM fixture_local_trial_approvals WHERE id=$1`, f.f.authority.a.ID).Scan(&retained); e != nil {
		t.Fatal(e)
	}
	f.port.beforeLoad = nil
	f.signer.key.D.SetInt64(0)
	v, err = f.approve(t)
	if err != nil || v.Compact != retained {
		t.Fatal("late retry minted a new approval", err)
	}
	f.f.unchanged(t)
}
func TestLocalTrialSignedConfigRejectsMissingForeignAndChangedAuditCustody(t *testing.T) {
	for _, kind := range []string{"missing", "actor", "link", "compact"} {
		t.Run(kind, func(t *testing.T) {
			f := newSignedTrialFixture(t)
			if _, e := f.approve(t); e != nil {
				t.Fatal(e)
			}
			query := map[string]string{
				"missing": `DELETE FROM fixture_local_trial_approval_audit WHERE id=$1`,
				"actor":   `UPDATE fixture_local_trial_approval_audit SET actor='foreign-actor' WHERE id=$1`,
				"link":    `UPDATE fixture_local_trial_approval_audit SET before_hash='foreign-link' WHERE id=$1`,
				"compact": `UPDATE fixture_local_trial_approvals SET compact='unsigned' WHERE id=$1`,
			}[kind]
			if _, e := fixtureOwner.Exec(query, f.f.authority.a.ID); e != nil {
				t.Fatal(e)
			}
			if v, e := f.approve(t); e == nil || v != (LocalTrialSignedApproval{}) {
				t.Fatal("foreign first custody accepted")
			}
			f.f.unchanged(t)
		})
	}
}
