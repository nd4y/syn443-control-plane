//go:build postgres

package deviceprovisioning

import (
	"context"
	"crypto/ecdsa"
	"database/sql"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
)

// Synthetic, independently supplied authority. The disposable owner database
// stands in for a future restricted POLICY login in this test file only.
// No reader port retains the CONFIG producer, its store or any private key.
type fixturePolicyAuthority struct {
	admission LocalTrialConfigAdmission
	baseline  []byte
	captures  int
	locks     int
	revoke    bool
}

func (f *fixturePolicyAuthority) CapturePolicyAdmission(ctx context.Context, id string, _ time.Time) (LocalTrialConfigAdmission, error) {
	f.captures++
	if ctx.Err() != nil || f.revoke || id != f.admission.ID {
		return LocalTrialConfigAdmission{}, enrollment.ErrDenied
	}
	return f.admission, nil
}

func (f *fixturePolicyAuthority) LockPolicyAdmission(ctx context.Context, tx *sql.Tx, a LocalTrialConfigAdmission, anchor time.Time) error {
	f.locks++
	if f.revoke || a != f.admission || anchor.UnixMilli() >= a.TrialUntilMs {
		return enrollment.ErrDenied
	}
	var current bool
	err := tx.QueryRowContext(ctx, `SELECT true FROM fixture_local_trial_authority g
 JOIN identity_accounts x ON x.owner=$2 AND x.enabled AND x.grant_hash=$3 AND least(x.valid_until,9007199254740)*1000>$4
 JOIN identity_devices d ON d.owner=x.owner AND d.id=g.device AND d.jkt=g.jkt AND d.active AND d.approved
 JOIN catalog_acl acl ON acl.actor=g.actor AND acl.action=g.action AND acl.target_kind='device' AND acl.target_id=d.id
 JOIN managed_local_trial_config_incarnations i ON i.actor=acl.actor AND i.action=acl.action AND i.target_kind=acl.target_kind AND i.target_id=acl.target_id
 JOIN managed_configuration_previews p ON p.actor=g.actor AND p.id=$5
 WHERE g.id=$1 AND g.permitted AND g.incarnation=i.incarnation AND g.actor=$6 AND g.action=$7 AND i.incarnation=$8
 AND least(acl.expires,9007199254740)*1000>$9 AND d.id=$10 AND d.jkt=$11 AND g.epoch=$12 AND g.floor=$13 AND d.revision=$14
 AND sha256(d.publication)=$15 AND translate(encode(sha256(convert_to(p.ticket,'UTF8')),'base64'),'+/=','-_')=$16
 AND p.issued_at_ms<=$17 AND p.expires_at_ms>$17 FOR SHARE OF x,d,acl,i,p,g`,
		a.ID, a.Owner, a.GrantHash, a.RestoreUntilMs, a.PreviewID, a.Actor, a.Action, a.GrantIncarnation,
		a.TrialUntilMs, a.Binding.OwnDevice, a.Binding.KeyThumbprint, a.Binding.SecurityEpoch, a.Binding.RevocationFloor,
		a.Binding.BaselinePolicyRevision, f.baseline, a.PreviewHash, anchor.UnixMilli()).Scan(&current)
	if err != nil || !current {
		return enrollment.ErrDenied
	}
	return nil
}

type fixturePolicyProjections struct {
	reads int
	after func()
}

func (*fixturePolicyProjections) BeginPolicyRead(ctx context.Context) (*sql.Tx, error) {
	return fixtureOwner.BeginTx(ctx, nil)
}

func (f *fixturePolicyProjections) LockPolicyProjection(ctx context.Context, tx *sql.Tx, a LocalTrialConfigAdmission, _ time.Time) (LocalTrialPolicyProjection, error) {
	f.reads++
	var p LocalTrialPolicyProjection
	var retain, approve, project int64
	err := tx.QueryRowContext(ctx, `SELECT r.id,r.scope_hash,r.ciphertext_hash,r.retained_at_ms,r.authority_until_ms,
 j.candidate_hash,j.trial_hash,j.artifact_hash,c.compact,c.compact_hash,v.expires_at_ms,j.approval_until_ms,r.audit_id,c.audit_id,j.audit_id
 FROM managed_local_trial_config_retentions r JOIN managed_local_trial_config_approvals c ON c.id=r.id
 JOIN managed_local_trial_approval_projections j ON j.id=c.id AND j.compact_hash=c.compact_hash AND j.artifact_hash=c.artifact_hash
 JOIN managed_configuration_previews v ON v.id=$2 AND v.actor=r.actor
 WHERE r.id=$1 AND r.actor=$3 AND r.owner=$4 AND r.device=$5 AND r.incarnation=$6 AND r.trial_id=$7
 AND r.created_at_ms=$8 AND r.trial_until_ms=$9 AND r.restore_until_ms=$10
 AND r.scope_hash=translate(encode(sha256(r.scope),'base64'),'+/=','-_')
 AND r.ciphertext_hash=translate(encode(sha256(r.ciphertext),'base64'),'+/=','-_') FOR SHARE OF r,c,j,v`,
		a.ID, a.PreviewID, a.Actor, a.Owner, a.Binding.OwnDevice, a.GrantIncarnation, a.Binding.TrialID,
		a.CreatedAtMs, a.TrialUntilMs, a.RestoreUntilMs).Scan(&p.AdmissionID, &p.ScopeHash, &p.CiphertextHash, &p.RetainedAtMs,
		&p.AuthorityUntilMs, &p.CandidateContentHash, &p.TrialHash, &p.ArtifactHash, &p.Compact, &p.CompactHash,
		&p.PreviewExpiresAtMs, &p.ApprovalUntilMs, &retain, &approve, &project)
	if err != nil {
		return LocalTrialPolicyProjection{}, err
	}
	read := func(id int64, audit *LocalTrialPolicyAudit) error {
		return tx.QueryRowContext(ctx, `SELECT q.id,q.actor,q.action,q.target,q.request_id,q.outcome,q.before_hash,q.after_hash,
 (SELECT count(*) FROM catalog_audit x WHERE x.request_id=q.request_id AND x.action=q.action
 AND (q.action<>'configuration.local-trial.project' OR x.service_actor=current_user))
 FROM catalog_audit q WHERE q.id=$1 AND q.service_actor=current_user FOR SHARE OF q`, id).
			Scan(&audit.ID, &audit.Actor, &audit.Action, &audit.Target, &audit.RequestID, &audit.Outcome, &audit.BeforeHash, &audit.AfterHash, &audit.Count)
	}
	if read(retain, &p.Retention) != nil || read(approve, &p.Approval) != nil || read(project, &p.Projection) != nil {
		return LocalTrialPolicyProjection{}, enrollment.ErrDenied
	}
	if f.after != nil {
		f.after()
	}
	return p, nil
}

func fixturePolicyReader(t *testing.T) (*LocalTrialPolicyReader, *fixturePolicyAuthority, *fixturePolicyProjections, LocalTrialSignedApproval, time.Time) {
	t.Helper()
	f := newSQLTrialRetentionFixture(t)
	installTrialProjection(t, f)
	a := &fixturePolicyAuthority{admission: f.f.authority.a}
	if err := fixtureOwner.QueryRow(`SELECT sha256(publication) FROM identity_devices WHERE id=$1`, a.admission.Binding.OwnDevice).Scan(&a.baseline); err != nil {
		t.Fatal("pin synthetic ordinary baseline independently", err)
	}
	// Pin a public point before the producer writes its first approval.
	store := &fixturePolicyProjections{}
	reader, err := NewLocalTrialPolicyReader(a.admission.ID, a, store, map[string]*ecdsa.PublicKey{"trial-config": &f.key.PublicKey})
	if err != nil {
		t.Fatal(err)
	}
	first, err := f.approve(t)
	if err != nil {
		t.Fatal("create first through the projected CONFIG signer", err)
	}
	f.key.D.SetInt64(0)
	f.signer.key.D.SetInt64(0)
	f.f.owner.compiler.Store = nil
	return reader, a, store, first, f.f.n.f.now.Add(2 * time.Second).Add(time.Since(f.started))
}

func TestLocalTrialPolicyReaderVerifiesProjectedFirstWithoutConfigKeys(t *testing.T) {
	reader, authority, store, first, now := fixturePolicyReader(t)
	for range 2 {
		got, err := reader.ReadApproval(t.Context(), now)
		if err != nil || got.Trial != first.Trial || got.Approval.Compact != first.Compact || got.Permit != (LocalTrialFirstCompact{}) {
			t.Fatal("independently verify signed projection without CONFIG keys", err)
		}
	}
	if authority.captures != 2 || authority.locks != 4 || store.reads != 2 {
		t.Fatal("retry skipped live authority or the second transaction fence")
	}
	checkTrialProjectionCounts(t, 1)
	store.after = func() { authority.revoke = true }
	if got, err := reader.ReadApproval(t.Context(), now); err == nil || got != (LocalTrialPolicySnapshot{}) || authority.locks != 6 {
		t.Fatal("withdrawal during read released original signed bytes")
	}
}

func TestLocalTrialPolicyReaderRequiresCurrentOriginalAuthority(t *testing.T) {
	reader, authority, store, _, now := fixturePolicyReader(t)
	if _, err := reader.ReadApproval(t.Context(), now); err != nil {
		t.Fatal("initial read", err)
	}
	if _, err := fixtureOwner.Exec(`UPDATE fixture_local_trial_authority SET floor=floor+1 WHERE id=$1`, authority.admission.ID); err != nil {
		t.Fatal(err)
	}
	if got, err := reader.ReadApproval(t.Context(), now); err == nil || got != (LocalTrialPolicySnapshot{}) || store.reads != 1 {
		t.Fatal("changed floor still allowed access to the projection")
	}
	if _, err := fixtureOwner.Exec(`UPDATE fixture_local_trial_authority SET floor=floor-1 WHERE id=$1`, authority.admission.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := reader.ReadApproval(t.Context(), now); err != nil {
		t.Fatal("recheck exact original synthetic authority", err)
	}
	a := authority.admission
	result, err := fixtureOwner.Exec(`UPDATE catalog_acl SET expires=expires+1 WHERE actor=$1 AND action=$2 AND target_kind='device' AND target_id=$3`,
		a.Actor, a.Action, a.Binding.OwnDevice)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		t.Fatal("change exactly one trial grant", err)
	}
	if got, err := reader.ReadApproval(t.Context(), now); err == nil || got != (LocalTrialPolicySnapshot{}) || store.reads != 2 {
		t.Fatal("replacement grant adopted a valid older signature")
	}
}

func TestLocalTrialPolicyReaderRejectsMissingOrDamagedCustody(t *testing.T) {
	reader, _, store, _, now := fixturePolicyReader(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	store.after = cancel
	if got, err := reader.ReadApproval(ctx, now); err == nil || got != (LocalTrialPolicySnapshot{}) || store.reads != 1 {
		t.Fatal("late canceled read disclosed an approval")
	}
	store.after = nil
	if _, err := reader.ReadApproval(t.Context(), now); err != nil {
		t.Fatal("intact custody", err)
	}
	if _, err := fixtureOwner.Exec(`UPDATE catalog_audit SET outcome='invalid' WHERE action='configuration.local-trial.project'`); err != nil {
		t.Fatal(err)
	}
	if got, err := reader.ReadApproval(t.Context(), now); err == nil || got != (LocalTrialPolicySnapshot{}) {
		t.Fatal("damaged projection audit accepted")
	}
	if _, err := fixtureOwner.Exec(`UPDATE catalog_audit SET outcome='projected' WHERE action='configuration.local-trial.project'`); err != nil {
		t.Fatal(err)
	}
	if _, err := reader.ReadApproval(t.Context(), now); err != nil {
		t.Fatal("synthetic original receipt", err)
	}
	if _, err := fixtureOwner.Exec(`DELETE FROM managed_local_trial_approval_projections WHERE id=$1`, reader.id); err != nil {
		t.Fatal(err)
	}
	if got, err := reader.ReadApproval(t.Context(), now); err == nil || got != (LocalTrialPolicySnapshot{}) {
		t.Fatal("missing projection was reconstructed or cached")
	}
}
