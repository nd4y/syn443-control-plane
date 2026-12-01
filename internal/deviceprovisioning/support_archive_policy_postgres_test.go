//go:build postgres

package deviceprovisioning

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/nd4y/syn443-control-plane/internal/supportarchive"
)

type archivePolicyFixture struct {
	*archiveConfigurationFixture
	issuer *ArchiveOwnerPolicy
}

func newArchivePolicyFixture(t *testing.T) *archivePolicyFixture {
	t.Helper()
	f := newArchiveConfigurationFixture(t)
	if _, err := fixtureOwner.Exec(ArchivePolicySchema); err != nil {
		t.Fatal("install explicit owner POLICY schema", err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := NewArchiveOwnerPolicy(f.owner, "synthetic-archive-policy", key, f.config.roots, map[string]*ecdsa.PublicKey{"synthetic-archive-policy": &key.PublicKey})
	if err != nil {
		t.Fatal(err)
	}
	return &archivePolicyFixture{f, issuer}
}

func (f *archivePolicyFixture) ready(t *testing.T) ArchiveAdmissionView {
	t.Helper()
	view := f.admit(t)
	if _, err := f.config.Approve(t.Context(), f.id, f.f.n.f.now.Add(time.Second)); err != nil {
		t.Fatal("actual first CONFIG producer", err)
	}
	return view
}

func (f *archivePolicyFixture) policyState(t *testing.T, permits, audits int) {
	t.Helper()
	var p, a int
	err := fixtureOwner.QueryRow(`SELECT (SELECT count(*) FROM managed_support_archive_permits WHERE command_id=$1),
 (SELECT count(*) FROM catalog_audit WHERE action='support.archive.issue' AND target=$2)`, f.id, f.request.TargetDevice).Scan(&p, &a)
	if err != nil || p != permits || a != audits {
		t.Fatal("wrong first POLICY atomic state", p, a, err)
	}
	f.state(t, 0, 1, 1)
}

func (f *archivePolicyFixture) verify(t *testing.T, view ArchiveOwnerPermit, until int64) policy.VerifiedSupportArchivePermit {
	t.Helper()
	var inc int64
	if err := fixtureOwner.QueryRow(`SELECT request_grant_incarnation FROM managed_support_archive_commands WHERE id=$1`, f.id).Scan(&inc); err != nil {
		t.Fatal(err)
	}
	c := view.Command
	live := supportarchive.LiveBinding{TargetDevice: c.TargetDevice, KeyThumbprint: c.KeyThumbprint, AuthorizationBinding: c.AuthorizationBinding,
		SecurityEpoch: c.SecurityEpoch, RevocationFloor: c.RevocationFloor, UntilMs: until}
	operator := supportarchive.OperatorBinding{RequesterHash: f.f.n.actor.ID, GrantIncarnation: inc, UntilMs: until}
	verified, err := policy.VerifySupportArchivePermit(view.Compact, string(f.compact(t)), c, live, operator, f.issuer.configRoots, f.issuer.policyRoots, f.f.n.f.now.Add(3*time.Second))
	if err != nil {
		t.Fatal("independent retained CONFIG and POLICY signature verification", err)
	}
	return verified
}

func TestSupportArchiveOwnerPolicyJoinsActualAdmissionAndConfiguration(t *testing.T) {
	f := newArchivePolicyFixture(t)
	f.f.n.f.v.p.Expires = f.f.n.f.now.Add(80 * time.Second).Unix()
	first := f.admit(t)
	if _, err := f.issuer.Issue(t.Context(), f.id, f.f.n.f.now.Add(time.Second)); !errors.Is(err, enrollment.ErrDenied) {
		t.Fatal("POLICY issued without CONFIG", err)
	}
	f.state(t, 1, 0, 0)
	if _, err := f.config.Approve(t.Context(), f.id, f.f.n.f.now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	firstConfig := f.compact(t)
	// POLICY cannot rely on an available original receipt verifier or box key.
	store, err := enrollment.NewStore(fixtureOwner, bytes.Repeat([]byte{93}, 32))
	if err != nil {
		t.Fatal(err)
	}
	f.owner.store = store
	f.owner.verifier = nil
	view, err := f.issuer.Issue(t.Context(), f.id, f.f.n.f.now.Add(2*time.Second))
	if err != nil {
		t.Fatal("actual joined POLICY producer", err)
	}
	verified := f.verify(t, view, first.AdmissionUntilMs)
	if view.Command != first.Command || verified.Claims.ExpiresAtMs != first.AdmissionUntilMs || verified.ApprovalHash != identity.Hash(firstConfig) ||
		verified.PermitHash != identity.Hash([]byte(view.Compact)) || !bytes.Equal(firstConfig, f.compact(t)) {
		t.Fatal("POLICY lost first CONFIG or original shortest deadline")
	}
	var compact []byte
	var hash, approvalHash string
	var issued, expires int64
	err = fixtureOwner.QueryRow(`SELECT permit,permit_hash,approval_hash,issued_at_ms,expires_at_ms FROM managed_support_archive_permits WHERE command_id=$1`, f.id).
		Scan(&compact, &hash, &approvalHash, &issued, &expires)
	if err != nil || string(compact) != view.Compact || hash != verified.PermitHash || approvalHash != verified.ApprovalHash || issued != verified.Claims.IssuedAtMs || expires != verified.Claims.ExpiresAtMs {
		t.Fatal("stored first POLICY bytes differ", err)
	}
	var linked bool
	err = fixtureOwner.QueryRow(`SELECT count(*)=1 FROM catalog_audit c JOIN catalog_audit p ON p.actor=c.actor AND p.target=c.target AND p.request_id=c.request_id
 WHERE c.action='support.archive.approve' AND p.action='support.archive.issue' AND c.after_hash=p.before_hash AND p.after_hash=$1
 AND c.outcome='allowed' AND p.outcome='allowed' AND p.observed_at=$2`, verified.PermitHash, issued/1000).Scan(&linked)
	if err != nil || !linked {
		t.Fatal("unpaired CONFIG to POLICY audit", err)
	}
	f.policyState(t, 1, 1)
}

func TestSupportArchiveOwnerPolicyRetainsExactFirstPortableRetry(t *testing.T) {
	f := newArchivePolicyFixture(t)
	first := f.ready(t)
	view, err := f.issuer.Issue(t.Context(), f.id, f.f.n.f.now.Add(2*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	// A successful repeat needs the retained first assertion and trust roots,
	// not an available private signer. Calling IssueSupportArchivePermit here
	// would fail and expose a regression even if ECDSA happened to repeat bytes.
	f.issuer.key = nil
	again, err := f.issuer.Issue(t.Context(), f.id, f.f.n.f.now.Add(3*time.Second))
	if err != nil || again != view {
		t.Fatal("retry signed again or renewed first permit", err)
	}
	f.policyState(t, 1, 1)
	for _, query := range []string{`UPDATE managed_support_archive_permits SET permit=permit WHERE command_id=$1`, `DELETE FROM managed_support_archive_permits WHERE command_id=$1`} {
		if _, err = fixtureOwner.Exec(query, f.id); err == nil {
			t.Fatal("first POLICY permit mutable")
		}
	}
	if _, err = f.issuer.Issue(t.Context(), f.id, time.UnixMilli(first.AdmissionUntilMs)); !errors.Is(err, enrollment.ErrDenied) {
		t.Fatal("expired POLICY replay escaped", err)
	}
	f.policyState(t, 1, 1)
}

func TestSupportArchiveOwnerPolicyRejectsExpiredOrRotatedAuthority(t *testing.T) {
	for _, kind := range []string{"deadline", "revoked", "regranted", "epoch", "device", "floor", "binding", "retry-regrant"} {
		t.Run(kind, func(t *testing.T) {
			f := newArchivePolicyFixture(t)
			first := f.ready(t)
			at := f.f.n.f.now.Add(2 * time.Second)
			retained := 0
			if kind == "retry-regrant" {
				if _, err := f.issuer.Issue(t.Context(), f.id, at); err != nil {
					t.Fatal(err)
				}
				retained = 1
			}
			switch kind {
			case "deadline":
				at = time.UnixMilli(first.AdmissionUntilMs)
			case "revoked", "regranted", "retry-regrant":
				if _, err := fixtureOwner.Exec(`DELETE FROM catalog_acl WHERE actor=$1 AND action='support.archive.request' AND target_id=$2`, f.f.n.actor.ID, f.request.TargetDevice); err != nil {
					t.Fatal(err)
				}
				if kind != "revoked" {
					f.f.grant(t, supportarchive.RequestGrant, f.request.TargetDevice, f.f.n.f.now.Add(time.Hour))
				}
			case "epoch":
				f.f.head.Add(1)
			case "device":
				if _, err := fixtureOwner.Exec(`UPDATE identity_devices SET active=false WHERE id=$1`, f.request.TargetDevice); err != nil {
					t.Fatal(err)
				}
			case "floor":
				if _, err := fixtureOwner.Exec(`UPDATE managed_support_status_device_floors SET floor=$2 WHERE device=$1`, f.request.TargetDevice, first.Command.RevocationFloor+1); err != nil {
					t.Fatal(err)
				}
			case "binding":
				if _, err := fixtureOwner.Exec(`UPDATE identity_accounts SET grant_hash=$2 WHERE owner=(SELECT owner FROM identity_devices WHERE id=$1)`, f.request.TargetDevice, identity.Hash([]byte("synthetic rotated archive account grant"))); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := f.issuer.Issue(t.Context(), f.id, at.Add(time.Millisecond)); !errors.Is(err, enrollment.ErrDenied) {
				t.Fatal("stale original authority issued or replayed POLICY", err)
			}
			f.policyState(t, retained, retained)
		})
	}
}

func TestSupportArchiveOwnerPolicyRequiresDistinctRootsAndAuditLineage(t *testing.T) {
	for _, kind := range []string{"config-root", "policy-root", "same-key-id", "same-public-point", "malformed-root", "missing-config-audit", "missing-retry-audit"} {
		t.Run(kind, func(t *testing.T) {
			f := newArchivePolicyFixture(t)
			f.ready(t)
			retained := 0
			switch kind {
			case "config-root", "policy-root":
				key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				if kind == "config-root" {
					f.issuer.configRoots = map[string]*ecdsa.PublicKey{f.config.kid: &key.PublicKey}
				} else {
					f.issuer.policyRoots = map[string]*ecdsa.PublicKey{f.issuer.kid: &key.PublicKey}
				}
			case "same-key-id":
				f.issuer.kid = f.config.kid
				f.issuer.policyRoots = map[string]*ecdsa.PublicKey{f.config.kid: &f.issuer.key.PublicKey}
			case "same-public-point":
				f.issuer.key = f.config.key
				f.issuer.policyRoots = map[string]*ecdsa.PublicKey{f.issuer.kid: &f.config.key.PublicKey}
			case "malformed-root":
				f.issuer.policyRoots = map[string]*ecdsa.PublicKey{f.issuer.kid: {}}
			case "missing-config-audit":
				if _, err := fixtureOwner.Exec(`DELETE FROM catalog_audit WHERE action='support.archive.approve' AND target=$1`, f.request.TargetDevice); err != nil {
					t.Fatal(err)
				}
			case "missing-retry-audit":
				if _, err := f.issuer.Issue(t.Context(), f.id, f.f.n.f.now.Add(2*time.Second)); err != nil {
					t.Fatal(err)
				}
				retained = 1
				if _, err := fixtureOwner.Exec(`DELETE FROM catalog_audit WHERE action='support.archive.issue' AND target=$1`, f.request.TargetDevice); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := f.issuer.Issue(t.Context(), f.id, f.f.n.f.now.Add(3*time.Second)); !errors.Is(err, enrollment.ErrDenied) {
				t.Fatal("wrong roots or missing first audit accepted", err)
			}
			var permits int
			if err := fixtureOwner.QueryRow(`SELECT count(*) FROM managed_support_archive_permits WHERE command_id=$1`, f.id).Scan(&permits); err != nil || permits != retained {
				t.Fatal("invalid chain mutated first permit", err)
			}
		})
	}
}

func TestSupportArchiveOwnerPolicyAuditAndConstraintFailuresRollback(t *testing.T) {
	for _, mode := range []string{"raise", "drop", "rewrite", "deferred", "wrong-approval-hash"} {
		t.Run(mode, func(t *testing.T) {
			f := newArchivePolicyFixture(t)
			f.ready(t)
			if mode == "wrong-approval-hash" {
				tx, err := fixtureOwner.BeginTx(t.Context(), nil)
				if err != nil {
					t.Fatal(err)
				}
				defer tx.Rollback()
				compact := []byte("synthetic invalid permit assertion")
				if _, err = tx.Exec(`INSERT INTO managed_support_archive_permits VALUES($1,$2,$3,$4,$5,$6)`, f.id, compact, identity.Hash(compact), identity.Hash([]byte("synthetic unrelated first approval")), f.f.n.f.now.Add(2*time.Second).UnixMilli(), f.f.n.f.now.Add(3*time.Second).UnixMilli()); err != nil {
					t.Fatal("deferred lineage setup", err)
				}
				if err = tx.Commit(); err == nil {
					t.Fatal("mismatched first CONFIG lineage committed")
				}
				f.policyState(t, 0, 0)
				return
			}
			body := `IF NEW.action='support.archive.issue' THEN RAISE EXCEPTION 'synthetic archive POLICY audit rejection'; END IF; RETURN NEW;`
			if mode == "drop" {
				body = `IF NEW.action='support.archive.issue' THEN RETURN NULL; END IF; RETURN NEW;`
			}
			if mode == "rewrite" {
				body = `IF NEW.action='support.archive.issue' THEN NEW.before_hash=''; END IF; RETURN NEW;`
			}
			if _, err := fixtureOwner.Exec(`CREATE OR REPLACE FUNCTION archive_policy_fixture_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN ` + body + ` END $$`); err != nil {
				t.Fatal(err)
			}
			trigger := `CREATE TRIGGER archive_policy_fixture_audit BEFORE INSERT ON catalog_audit FOR EACH ROW EXECUTE FUNCTION archive_policy_fixture_audit()`
			if mode == "deferred" {
				trigger = `CREATE CONSTRAINT TRIGGER archive_policy_fixture_audit AFTER INSERT ON catalog_audit DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION archive_policy_fixture_audit()`
			}
			if _, err := fixtureOwner.Exec(trigger); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if _, err := fixtureOwner.Exec(`DROP TRIGGER IF EXISTS archive_policy_fixture_audit ON catalog_audit; DROP FUNCTION IF EXISTS archive_policy_fixture_audit()`); err != nil {
					t.Error(err)
				}
			})
			if _, err := f.issuer.Issue(t.Context(), f.id, f.f.n.f.now.Add(2*time.Second)); !errors.Is(err, enrollment.ErrUnavailable) {
				t.Fatal("failed POLICY audit committed permit", err)
			}
			f.policyState(t, 0, 0)
		})
	}
}

func TestSupportArchiveOwnerPolicySerializesAndFencesCommit(t *testing.T) {
	t.Run("concurrent-first", func(t *testing.T) {
		f := newArchivePolicyFixture(t)
		f.ready(t)
		holder, err := fixtureOwner.BeginTx(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer holder.Rollback()
		if _, err = holder.Exec(`SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "support-archive/"+f.id); err != nil {
			t.Fatal(err)
		}
		type answer struct {
			view ArchiveOwnerPermit
			err  error
		}
		done := make(chan answer, 2)
		for range 2 {
			go func() {
				v, e := f.issuer.Issue(t.Context(), f.id, f.f.n.f.now.Add(2*time.Second))
				done <- answer{v, e}
			}()
		}
		until := time.Now().Add(2 * time.Second)
		for {
			var waiting int
			if err = fixtureOwner.QueryRow(`SELECT count(*) FROM pg_locks WHERE locktype='advisory' AND NOT granted`).Scan(&waiting); err != nil {
				t.Fatal(err)
			}
			if waiting >= 2 {
				break
			}
			if time.Now().After(until) {
				t.Fatal("POLICY contenders did not reach command serialization")
			}
			time.Sleep(time.Millisecond)
		}
		if err = holder.Commit(); err != nil {
			t.Fatal(err)
		}
		a, b := <-done, <-done
		if a.err != nil || b.err != nil || a.view != b.view {
			t.Fatal("concurrent first POLICY diverged", a.err, b.err)
		}
		f.policyState(t, 1, 1)
	})
	for _, kind := range []string{"epoch", "original-grant", "deadline"} {
		t.Run("postcommit-"+kind, func(t *testing.T) {
			f := newArchivePolicyFixture(t)
			first := f.ready(t)
			at := f.f.n.f.now.Add(2 * time.Second)
			finish := time.Now()
			rotated := false
			if kind == "deadline" {
				at = time.UnixMilli(first.AdmissionUntilMs - 2000)
				finish = time.Now().Add(2100 * time.Millisecond)
			}
			f.owner.head = func(ctx context.Context) (int64, error) {
				var count int
				err := fixtureOwner.QueryRowContext(ctx, `SELECT count(*) FROM managed_support_archive_permits WHERE command_id=$1`, f.id).Scan(&count)
				if err != nil {
					return 0, err
				}
				if count == 1 {
					switch kind {
					case "epoch":
						return f.f.head.Load() + 1, nil
					case "original-grant":
						if !rotated {
							rotated = true
							tx, e := fixtureOwner.BeginTx(ctx, nil)
							if e != nil {
								return 0, e
							}
							defer tx.Rollback()
							if _, e = tx.ExecContext(ctx, `DELETE FROM catalog_acl WHERE actor=$1 AND action='support.archive.request' AND target_id=$2`, f.f.n.actor.ID, f.request.TargetDevice); e != nil {
								return 0, e
							}
							if _, e = tx.ExecContext(ctx, `INSERT INTO catalog_acl(actor,action,target_kind,target_id,expires) VALUES($1,'support.archive.request','device',$2,$3)`, f.f.n.actor.ID, f.request.TargetDevice, f.f.n.f.now.Add(time.Hour).Unix()); e != nil {
								return 0, e
							}
							if e = tx.Commit(); e != nil {
								return 0, e
							}
						}
					case "deadline":
						timer := time.NewTimer(time.Until(finish))
						defer timer.Stop()
						select {
						case <-timer.C:
						case <-ctx.Done():
							return 0, ctx.Err()
						}
					}
				}
				return f.f.head.Load(), nil
			}
			view, err := f.issuer.Issue(t.Context(), f.id, at)
			if !errors.Is(err, enrollment.ErrUnavailable) || view != (ArchiveOwnerPermit{}) {
				t.Fatal("late POLICY authority projected portable permit", err)
			}
			f.policyState(t, 1, 1)
		})
	}
}

func TestSupportArchiveOwnerPolicyLeavesRuntimeRestricted(t *testing.T) {
	f := newArchivePolicyFixture(t)
	f.ready(t)
	var zero ArchiveOwnerPolicy
	if _, err := zero.Issue(t.Context(), f.id, f.f.n.f.now); !errors.Is(err, enrollment.ErrDenied) {
		t.Fatal("zero POLICY enabled", err)
	}
	for _, at := range []time.Time{time.Time{}, time.Date(1000000, 1, 1, 0, 0, 0, 0, time.UTC)} {
		if _, err := f.issuer.Issue(t.Context(), f.id, at); !errors.Is(err, enrollment.ErrDenied) {
			t.Fatal("unbounded POLICY clock", err)
		}
	}
	for _, db := range []*sql.DB{fixtureControl, fixtureDevice, fixtureSigner, fixtureSourceWorker} {
		store, err := enrollment.NewStore(db, bytes.Repeat([]byte{91}, 32))
		if err != nil {
			t.Fatal(err)
		}
		admission, err := NewArchiveOwnerAdmission(store, f.owner.verifier, f.owner.origin, f.owner.acr, f.owner.head)
		if err != nil {
			t.Fatal(err)
		}
		issuer, err := NewArchiveOwnerPolicy(admission, f.issuer.kid, f.issuer.key, f.issuer.configRoots, f.issuer.policyRoots)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = issuer.Issue(t.Context(), f.id, f.f.n.f.now.Add(2*time.Second)); !errors.Is(err, enrollment.ErrDenied) {
			t.Fatal("runtime role used owner POLICY", err)
		}
		for _, query := range []string{`SELECT permit FROM managed_support_archive_permits`, `DELETE FROM managed_support_archive_permits`, `SELECT approval FROM managed_support_archive_approvals`} {
			if _, err = db.Exec(query); err == nil {
				t.Fatal("runtime direct assertion access allowed")
			}
		}
		if _, err = db.Exec(ArchivePolicySchema); err == nil {
			t.Fatal("runtime installed POLICY schema")
		}
	}
	f.policyState(t, 0, 0)
}
