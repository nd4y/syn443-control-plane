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
	"math/big"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/nd4y/syn443-control-plane/internal/supportarchive"
)

type archivePolicyWorkerFixture struct {
	*archiveConfigWorkerFixture
	policy        *SupportArchivePolicyIssuer
	originalProof []byte
}

func newArchivePolicyWorkerFixture(t *testing.T, ready bool) *archivePolicyWorkerFixture {
	t.Helper()
	f := newArchiveConfigWorkerFixture(t)
	if _, err := fixtureOwner.Exec(archivePolicyWorkerSchema); err != nil {
		t.Fatal("explicit disposable POLICY schema", err)
	}
	_, _, proof, _, _, _, _ := f.stored(t)
	t.Cleanup(func() { clear(proof) })
	if ready {
		if err := f.publisher.runSupportArchiveApproval(t.Context(), f.at, f.head); err != nil {
			t.Fatal("actual restricted CONFIG", err)
		}
		var approved int64
		if err := fixtureOwner.QueryRow(`SELECT approved_at_ms FROM managed_support_archive_approvals WHERE command_id=$1`, f.id).Scan(&approved); err != nil {
			t.Fatal(err)
		}
		f.at = time.UnixMilli(approved).Add(time.Second)
	}
	// Deliberately different from the original AEAD key. POLICY requires no
	// credential decryption capability or original principal verifier.
	store, err := enrollment.NewStore(fixtureSigner, bytes.Repeat([]byte{93}, 32))
	if err != nil {
		t.Fatal(err)
	}
	p, err := NewSupportArchivePolicyIssuer(store, f.head, f.issuer.kid, f.issuer.key, f.issuer.configRoots, f.issuer.policyRoots)
	if err != nil {
		t.Fatal(err)
	}
	return &archivePolicyWorkerFixture{f, p, proof}
}

func (f *archivePolicyWorkerFixture) statePolicy(t *testing.T, permits, audits int) {
	t.Helper()
	var p, a int
	err := fixtureOwner.QueryRow(`SELECT (SELECT count(*) FROM managed_support_archive_permits WHERE command_id=$1),
 (SELECT count(*) FROM catalog_audit WHERE action='support.archive.issue' AND target=$2)`, f.id, f.request.TargetDevice).Scan(&p, &a)
	if err != nil || p != permits || a != audits {
		t.Fatal("wrong durable POLICY state", p, a, err)
	}
}

func (f *archivePolicyWorkerFixture) permit(t *testing.T) ([]byte, int64, int64) {
	t.Helper()
	var raw []byte
	var issued, until int64
	if err := fixtureOwner.QueryRow(`SELECT permit,issued_at_ms,expires_at_ms FROM managed_support_archive_permits WHERE command_id=$1`, f.id).Scan(&raw, &issued, &until); err != nil {
		t.Fatal(err)
	}
	return raw, issued, until
}

func TestSupportArchivePolicyWorkerJoinsRestrictedProducersWithoutProofAccess(t *testing.T) {
	f := newArchivePolicyWorkerFixture(t, true)
	f.owner.verifier = nil
	f.publisher.Verifier = nil
	firstConfig := f.compact(t)
	created, err := f.policy.RunOnce(t.Context(), f.at)
	if err != nil || !created {
		t.Fatal("restricted POLICY did not issue first", err)
	}
	f.statePolicy(t, 1, 1)
	f.state(t, 0, 1, 1)
	raw, issued, until := f.permit(t)
	command, _, _, _, _, _, _ := f.stored(t)
	c, err := supportarchive.DecodeCommand(command)
	if err != nil {
		t.Fatal(err)
	}
	var incarnation int64
	if err = fixtureOwner.QueryRow(`SELECT request_grant_incarnation FROM managed_support_archive_commands WHERE id=$1`, f.id).Scan(&incarnation); err != nil {
		t.Fatal(err)
	}
	live := supportarchive.LiveBinding{TargetDevice: c.TargetDevice, KeyThumbprint: c.KeyThumbprint, AuthorizationBinding: c.AuthorizationBinding, SecurityEpoch: c.SecurityEpoch, RevocationFloor: c.RevocationFloor, UntilMs: until}
	operator := supportarchive.OperatorBinding{RequesterHash: f.f.n.actor.ID, GrantIncarnation: incarnation, UntilMs: until}
	verified, err := policy.VerifySupportArchivePermit(string(raw), string(firstConfig), c, live, operator, f.policy.configRoots, f.policy.policyRoots, time.UnixMilli(issued+100))
	if err != nil || verified.Claims.IssuedAtMs != issued || !bytes.Equal(firstConfig, f.compact(t)) {
		t.Fatal("independent full first proof chain", err)
	}
	if created, err = f.policy.RunOnce(t.Context(), time.UnixMilli(issued+200)); err != nil || created {
		t.Fatal("completed first permit was selected again", err)
	}
	f.statePolicy(t, 1, 1)
}

func TestSupportArchivePolicyWorkerPreservesFirstRetryAndSerializesIssuers(t *testing.T) {
	f := newArchivePolicyWorkerFixture(t, true)
	holder, err := fixtureOwner.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Rollback()
	if _, err = holder.Exec(`SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "support-archive/"+f.id); err != nil {
		t.Fatal(err)
	}
	type answer struct {
		view    ArchiveOwnerPermit
		created bool
		err     error
	}
	done := make(chan answer, 2)
	started := time.Now()
	for range 2 {
		go func() {
			v, c, e := f.policy.issue(t.Context(), f.id, f.at.Add(time.Since(started)))
			done <- answer{v, c, e}
		}()
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		var waiting int
		if err = fixtureOwner.QueryRow(`SELECT count(*) FROM pg_locks WHERE locktype='advisory' AND NOT granted`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting >= 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("issuers did not serialize")
		}
		time.Sleep(time.Millisecond)
	}
	if err = holder.Commit(); err != nil {
		t.Fatal(err)
	}
	a, b := <-done, <-done
	if a.err != nil || b.err != nil || a.view != b.view || a.created == b.created {
		t.Fatal("concurrent first permit diverged", a.err, b.err)
	}
	raw, issued, _ := f.permit(t)
	f.policy.key = nil
	again, created, err := f.policy.issue(t.Context(), f.id, time.UnixMilli(issued+200))
	if err != nil || created || again != a.view || again.Compact != string(raw) {
		t.Fatal("exact retry required a new signer", err)
	}
	f.statePolicy(t, 1, 1)
	t.Run("valid-first-permit-shorter-than-CONFIG", func(t *testing.T) {
		f := newArchivePolicyWorkerFixture(t, true)
		tx, err := fixtureSigner.BeginTx(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		scope, err := readRestrictedArchivePolicy(t.Context(), tx, f.id, f.f.head.Load(), f.at)
		defer scope.record.clear()
		if err != nil {
			t.Fatal(err)
		}
		command, _, err := scope.record.decode(f.id)
		if err != nil {
			t.Fatal(err)
		}
		operator := supportarchive.OperatorBinding{RequesterHash: scope.record.actor, GrantIncarnation: scope.record.incarnation, UntilMs: scope.until}
		live := supportarchive.LiveBinding{TargetDevice: command.TargetDevice, KeyThumbprint: command.KeyThumbprint, AuthorizationBinding: command.AuthorizationBinding,
			SecurityEpoch: command.SecurityEpoch, RevocationFloor: command.RevocationFloor, UntilMs: scope.until - 1000}
		compact, err := policy.IssueSupportArchivePermit(command, string(scope.record.approval), f.policy.configRoots, f.policy.kid, f.policy.key, live, operator, f.at)
		if err != nil {
			t.Fatal(err)
		}
		verified, err := policy.VerifySupportArchivePermit(compact, string(scope.record.approval), command, live, operator, f.policy.configRoots, f.policy.policyRoots, f.at)
		if err != nil {
			t.Fatal(err)
		}
		var recorded bool
		if err = tx.QueryRow(`SELECT managed_support_archive_policy_record($1,$2,$3,$4,$5,$6,$7,$8)`, f.id, f.f.head.Load(), f.at.UnixMilli(), scope.record.requestHash,
			scope.record.approvalHash, []byte(compact), verified.Claims.IssuedAtMs, verified.Claims.ExpiresAtMs).Scan(&recorded); err != nil || !recorded {
			t.Fatal("first bounded permit record", err)
		}
		if err = tx.Commit(); err != nil {
			t.Fatal(err)
		}
		f.policy.key = nil
		view, created, err := f.policy.issue(t.Context(), f.id, f.at.Add(200*time.Millisecond))
		if err != nil || created || view.Compact != compact {
			t.Fatal("short first permit invalidated the longer original CONFIG", err)
		}
		f.statePolicy(t, 1, 1)
	})
}

func TestSupportArchivePolicyWorkerRejectsMissingConfigAndRemainingProof(t *testing.T) {
	t.Run("missing-CONFIG", func(t *testing.T) {
		f := newArchivePolicyWorkerFixture(t, false)
		if _, _, err := f.policy.issue(t.Context(), f.id, f.at); !errors.Is(err, enrollment.ErrDenied) {
			t.Fatal("unapproved original issued", err)
		}
		f.statePolicy(t, 0, 0)
		f.state(t, 1, 0, 0)
	})
	t.Run("owner-corruption-retains-encrypted-proof", func(t *testing.T) {
		f := newArchivePolicyWorkerFixture(t, true)
		// Only the disposable owner injects an otherwise impossible corrupt
		// state. Normal runtime roles keep the insert guard and no table grants.
		tx, err := fixtureOwner.BeginTx(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		if _, err = tx.Exec(`ALTER TABLE managed_support_archive_admission_proofs DISABLE TRIGGER managed_support_archive_proof_insert_guard`); err != nil {
			t.Fatal(err)
		}
		if _, err = tx.Exec(`INSERT INTO managed_support_archive_admission_proofs VALUES($1,$2)`, f.id, f.originalProof); err != nil {
			t.Fatal(err)
		}
		if _, err = tx.Exec(`ALTER TABLE managed_support_archive_admission_proofs ENABLE TRIGGER managed_support_archive_proof_insert_guard`); err != nil {
			t.Fatal(err)
		}
		if err = tx.Commit(); err != nil {
			t.Fatal(err)
		}
		if _, _, err = f.policy.issue(t.Context(), f.id, f.at); !errors.Is(err, enrollment.ErrDenied) {
			t.Fatal("remaining encrypted original ignored", err)
		}
		if created, err := f.policy.RunOnce(t.Context(), f.at); err != nil || created {
			t.Fatal("unconsumed proof entered queue", err)
		}
		f.statePolicy(t, 0, 0)
		f.state(t, 1, 1, 1)
	})
}

func TestSupportArchivePolicyWorkerPinsDistinctRootsAndRejectsSubstitution(t *testing.T) {
	for _, mode := range []string{"same-id", "same-point", "malformed-root", "scalar", "mismatched-point"} {
		t.Run(mode, func(t *testing.T) {
			f := newArchivePolicyWorkerFixture(t, true)
			kid, key := f.issuer.kid, f.issuer.key
			configs, policies := f.issuer.configRoots, f.issuer.policyRoots
			switch mode {
			case "same-id":
				configs[kid] = &f.config.key.PublicKey
			case "same-point":
				configs["synthetic-overlap"] = &key.PublicKey
			case "malformed-root":
				configs["synthetic-malformed"] = &ecdsa.PublicKey{Curve: elliptic.P256()}
			case "scalar":
				copy := *key
				copy.D = big.NewInt(0)
				key = &copy
			case "mismatched-point":
				other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				copy := *key
				copy.D = other.D
				key = &copy
			}
			if _, err := NewSupportArchivePolicyIssuer(f.policy.store, f.head, kid, key, configs, policies); !errors.Is(err, enrollment.ErrDenied) {
				t.Fatal("unseparated signer configured", mode, err)
			}
			f.statePolicy(t, 0, 0)
		})
	}
	t.Run("external-key-and-root-mutations", func(t *testing.T) {
		f := newArchivePolicyWorkerFixture(t, true)
		f.issuer.key.D.SetInt64(0)
		f.issuer.configRoots[f.config.kid].X.SetInt64(0)
		delete(f.issuer.policyRoots, f.issuer.kid)
		if created, err := f.policy.RunOnce(t.Context(), f.at); err != nil || !created {
			t.Fatal("constructor retained mutable key material", err)
		}
		f.statePolicy(t, 1, 1)
	})
	t.Run("foreign-valid-CONFIG-roots", func(t *testing.T) {
		f := newArchivePolicyWorkerFixture(t, true)
		other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		f.policy.configRoots = map[string]*ecdsa.PublicKey{f.config.kid: &other.PublicKey}
		if _, _, err = f.policy.issue(t.Context(), f.id, f.at); !errors.Is(err, enrollment.ErrDenied) {
			t.Fatal("foreign first CONFIG trusted", err)
		}
		f.statePolicy(t, 0, 0)
	})
}

func TestSupportArchivePolicyWorkerRejectsCurrentAuthorityAndExpiry(t *testing.T) {
	for _, mode := range []string{"revoke", "regrant", "floor", "epoch", "device", "expiry"} {
		t.Run(mode, func(t *testing.T) {
			f := newArchivePolicyWorkerFixture(t, true)
			switch mode {
			case "revoke", "regrant":
				if _, err := fixtureOwner.Exec(`DELETE FROM catalog_acl WHERE actor=$1 AND action='support.archive.request' AND target_id=$2`, f.f.n.actor.ID, f.request.TargetDevice); err != nil {
					t.Fatal(err)
				}
				if mode == "regrant" {
					f.f.grant(t, supportarchive.RequestGrant, f.request.TargetDevice, f.f.n.f.now.Add(time.Hour))
				}
			case "floor":
				if _, err := fixtureOwner.Exec(`UPDATE managed_support_status_device_floors SET floor=floor+1 WHERE device=$1`, f.request.TargetDevice); err != nil {
					t.Fatal(err)
				}
			case "epoch":
				f.f.head.Add(1)
			case "device":
				if _, err := fixtureOwner.Exec(`UPDATE identity_devices SET active=false WHERE id=$1`, f.request.TargetDevice); err != nil {
					t.Fatal(err)
				}
			case "expiry":
				var until int64
				if err := fixtureOwner.QueryRow(`SELECT expires_at_ms FROM managed_support_archive_approvals WHERE command_id=$1`, f.id).Scan(&until); err != nil {
					t.Fatal(err)
				}
				f.at = time.UnixMilli(until)
			}
			if _, _, err := f.policy.issue(t.Context(), f.id, f.at); !errors.Is(err, enrollment.ErrDenied) {
				t.Fatal("obsolete original issued", mode, err)
			}
			f.statePolicy(t, 0, 0)
			f.state(t, 0, 1, 1)
		})
	}
}

func TestSupportArchivePolicyWorkerAuditAndConstraintFailuresRollback(t *testing.T) {
	for _, mode := range []string{"drop", "rewrite", "deferred"} {
		t.Run(mode, func(t *testing.T) {
			f := newArchivePolicyWorkerFixture(t, true)
			body := `IF NEW.action='support.archive.issue' THEN RETURN NULL; END IF; RETURN NEW;`
			if mode == "rewrite" {
				body = `IF NEW.action='support.archive.issue' THEN NEW.before_hash=''; END IF; RETURN NEW;`
			}
			if mode == "deferred" {
				body = `IF NEW.action='support.archive.issue' THEN RAISE EXCEPTION 'synthetic POLICY commit failure'; END IF; RETURN NEW;`
			}
			if _, err := fixtureOwner.Exec(`CREATE FUNCTION archive_policy_worker_fixture_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN ` + body + ` END $$`); err != nil {
				t.Fatal(err)
			}
			trigger := `CREATE TRIGGER archive_policy_worker_fixture_audit BEFORE INSERT ON catalog_audit FOR EACH ROW EXECUTE FUNCTION archive_policy_worker_fixture_audit()`
			if mode == "deferred" {
				trigger = `CREATE CONSTRAINT TRIGGER archive_policy_worker_fixture_audit AFTER INSERT ON catalog_audit DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION archive_policy_worker_fixture_audit()`
			}
			if _, err := fixtureOwner.Exec(trigger); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if _, err := fixtureOwner.Exec(`DROP TRIGGER IF EXISTS archive_policy_worker_fixture_audit ON catalog_audit; DROP FUNCTION IF EXISTS archive_policy_worker_fixture_audit()`); err != nil {
					t.Error(err)
				}
			})
			if _, _, err := f.policy.issue(t.Context(), f.id, f.at); !errors.Is(err, enrollment.ErrUnavailable) {
				t.Fatal("failed audit committed permit", mode, err)
			}
			f.statePolicy(t, 0, 0)
			f.state(t, 0, 1, 1)
		})
	}
	for _, action := range []string{"support.archive.approve", "support.archive.issue"} {
		t.Run("missing-"+action, func(t *testing.T) {
			f := newArchivePolicyWorkerFixture(t, true)
			if action == "support.archive.issue" {
				if _, _, err := f.policy.issue(t.Context(), f.id, f.at); err != nil {
					t.Fatal(err)
				}
				_, issued, _ := f.permit(t)
				f.at = time.UnixMilli(issued + 200)
			}
			if _, err := fixtureOwner.Exec(`DELETE FROM catalog_audit WHERE action=$1 AND target=$2`, action, f.request.TargetDevice); err != nil {
				t.Fatal(err)
			}
			if _, _, err := f.policy.issue(t.Context(), f.id, f.at); !errors.Is(err, enrollment.ErrUnavailable) {
				t.Fatal("missing first audit trusted", err)
			}
			if action == "support.archive.issue" {
				f.statePolicy(t, 1, 0)
			} else {
				f.statePolicy(t, 0, 0)
			}
		})
	}
}

func TestSupportArchivePolicyWorkerRechecksSQLAuthorityAfterCommit(t *testing.T) {
	for _, mode := range []string{"precommit-epoch", "postcommit-epoch", "postcommit-regrant", "postcommit-audit", "postcommit-deadline"} {
		t.Run(mode, func(t *testing.T) {
			f := newArchivePolicyWorkerFixture(t, true)
			if mode == "postcommit-deadline" {
				var until int64
				if err := fixtureOwner.QueryRow(`SELECT expires_at_ms FROM managed_support_archive_approvals WHERE command_id=$1`, f.id).Scan(&until); err != nil {
					t.Fatal(err)
				}
				f.at = time.UnixMilli(until - 1500)
			}
			finish := time.Now().Add(1600 * time.Millisecond)
			checks := 0
			var changed atomic.Bool
			f.policy.head = func(ctx context.Context) (int64, error) {
				checks++
				var committed bool
				err := fixtureOwner.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM managed_support_archive_permits WHERE command_id=$1)`, f.id).Scan(&committed)
				if err != nil {
					return 0, err
				}
				if mode == "precommit-epoch" && checks >= 3 {
					return f.f.head.Load() + 1, nil
				}
				if committed {
					if mode == "postcommit-epoch" {
						return f.f.head.Load() + 1, nil
					}
					if changed.CompareAndSwap(false, true) {
						if mode == "postcommit-regrant" {
							if _, err = fixtureOwner.ExecContext(ctx, `DELETE FROM catalog_acl WHERE actor=$1 AND action='support.archive.request' AND target_id=$2`, f.f.n.actor.ID, f.request.TargetDevice); err != nil {
								return 0, err
							}
							f.f.grant(t, supportarchive.RequestGrant, f.request.TargetDevice, f.f.n.f.now.Add(time.Hour))
						}
						if mode == "postcommit-audit" {
							if _, err = fixtureOwner.ExecContext(ctx, `DELETE FROM catalog_audit WHERE action='support.archive.approve' AND target=$1`, f.request.TargetDevice); err != nil {
								return 0, err
							}
						}
						if mode == "postcommit-deadline" {
							timer := time.NewTimer(time.Until(finish))
							defer timer.Stop()
							select {
							case <-timer.C:
							case <-ctx.Done():
								return 0, ctx.Err()
							}
						}
					}
				}
				return f.f.head.Load(), nil
			}
			view, created, err := f.policy.issue(t.Context(), f.id, f.at)
			want := enrollment.ErrUnavailable
			if mode == "precommit-epoch" {
				want = enrollment.ErrDenied
				f.statePolicy(t, 0, 0)
			} else {
				f.statePolicy(t, 1, 1)
			}
			if !errors.Is(err, want) || created || view != (ArchiveOwnerPermit{}) {
				t.Fatal("stale committed permit projected", mode, err)
			}
			if mode == "postcommit-regrant" {
				raw, issued, _ := f.permit(t)
				if _, _, err = f.policy.issue(t.Context(), f.id, time.UnixMilli(issued+200)); !errors.Is(err, enrollment.ErrDenied) {
					t.Fatal("lost reply adopted renewed grant", err)
				}
				again, _, _ := f.permit(t)
				if !bytes.Equal(raw, again) {
					t.Fatal("late failure replaced durable permit")
				}
			}
		})
	}
}

func TestSupportArchivePolicyWorkerRestrictsRuntimeRolesAndRawAccess(t *testing.T) {
	f := newArchivePolicyWorkerFixture(t, true)
	if err := f.policy.CheckRuntime(t.Context()); err != nil {
		t.Fatal("restricted archive POLICY preflight failed", err)
	}
	for _, db := range []*sql.DB{fixtureControl, fixtureDevice, fixtureSourceWorker, fixtureOwner} {
		var selected sql.NullString
		if err := db.QueryRow(`SELECT managed_support_archive_policy_candidate($1,$2)`, f.f.head.Load(), f.at.UnixMilli()).Scan(&selected); err == nil {
			t.Fatal("foreign candidate role")
		}
		var until int64
		if err := db.QueryRow(`SELECT authority_until_ms FROM managed_support_archive_policy_fence($1,$2,$3)`, f.id, f.f.head.Load(), f.at.UnixMilli()).Scan(&until); err == nil {
			t.Fatal("foreign POLICY fence")
		}
		var saved bool
		if err := db.QueryRow(`SELECT managed_support_archive_policy_record($1,$2,$3,$4,$5,$6,$7,$8)`, f.id, f.f.head.Load(), f.at.UnixMilli(), "synthetic", "synthetic", []byte("synthetic"), f.at.UnixMilli(), f.at.Add(time.Second).UnixMilli()).Scan(&saved); err == nil {
			t.Fatal("foreign POLICY record")
		}
		store, err := enrollment.NewStore(db, bytes.Repeat([]byte{93}, 32))
		if err != nil {
			t.Fatal(err)
		}
		copy := *f.policy
		copy.store = store
		if _, err = copy.RunOnce(t.Context(), f.at); !errors.Is(err, enrollment.ErrDenied) {
			t.Fatal("issuer accepted foreign connection", err)
		}
	}
	for _, query := range []string{`SELECT receipt FROM managed_support_archive_admission_proofs`, `SELECT approval FROM managed_support_archive_approvals`, `SELECT permit FROM managed_support_archive_permits`, `DELETE FROM managed_support_archive_permits`,
		`SELECT * FROM managed_support_archive_control_authority('synthetic','synthetic',1,1)`} {
		if _, err := fixtureSigner.Exec(query); err == nil {
			t.Fatal("direct archive custody grant")
		}
	}
	f.statePolicy(t, 0, 0)
}

func TestSupportArchivePolicyWorkerClockCoversDispatchAndNestedFenceOnce(t *testing.T) {
	t.Run("existing-first-after-pre-SQL-delay", func(t *testing.T) {
		f := newArchivePolicyWorkerFixture(t, true)
		first, created, err := f.policy.issue(t.Context(), f.id, f.at.Add(2*time.Second))
		if err != nil || !created {
			t.Fatal("first real permit", err)
		}
		raw, issued, until := f.permit(t)
		tx, err := fixtureSigner.BeginTx(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		anchor := time.UnixMilli(issued - 150)
		// Before the fix the function-entry clock omits this dispatch interval
		// and rejects the already committed first permit as being in the future.
		if _, err = tx.ExecContext(t.Context(), `SELECT pg_sleep(0.35)`); err != nil {
			t.Fatal(err)
		}
		view, err := readRestrictedArchivePolicy(t.Context(), tx, f.id, f.f.head.Load(), anchor)
		defer view.record.clear()
		if err != nil || !bytes.Equal(view.record.permit, raw) || view.record.issued != issued || view.record.permitUntil != until {
			t.Fatal("pre-dispatch time lost the immutable first permit", err)
		}
		if err = tx.Rollback(); err != nil {
			t.Fatal(err)
		}
		// The change does not waive the independent fresh Go signature clock.
		if _, _, err = f.policy.issue(t.Context(), f.id, time.UnixMilli(issued-5000)); !errors.Is(err, enrollment.ErrDenied) {
			t.Fatal("genuinely future permit became usable", err)
		}
		f.policy.key = nil
		again, made, err := f.policy.issue(t.Context(), f.id, time.UnixMilli(issued+750))
		if err != nil || made || again != first {
			t.Fatal("retry changed first bytes or required signer", err)
		}
		f.statePolicy(t, 1, 1)
	})
	t.Run("expired-before-function-entry", func(t *testing.T) {
		f := newArchivePolicyWorkerFixture(t, true)
		if _, _, err := f.policy.issue(t.Context(), f.id, f.at); err != nil {
			t.Fatal(err)
		}
		first, _, until := f.permit(t)
		tx, err := fixtureSigner.BeginTx(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		anchor := time.UnixMilli(until - 150)
		if _, err = tx.ExecContext(t.Context(), `SELECT pg_sleep(0.35)`); err != nil {
			t.Fatal(err)
		}
		view, err := readRestrictedArchivePolicy(t.Context(), tx, f.id, f.f.head.Load(), anchor)
		defer view.record.clear()
		if !errors.Is(err, enrollment.ErrDenied) {
			t.Fatal("dispatch omitted from strict expiry", err)
		}
		if err = tx.Rollback(); err != nil {
			t.Fatal(err)
		}
		again, _, _ := f.permit(t)
		if !bytes.Equal(first, again) {
			t.Fatal("expired read changed first bytes")
		}
		f.statePolicy(t, 1, 1)
	})
	t.Run("record-and-nested-final-fence-count-time-once", func(t *testing.T) {
		f := newArchivePolicyWorkerFixture(t, true)
		tx, err := fixtureSigner.BeginTx(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		anchor := f.at
		scope, err := readRestrictedArchivePolicy(t.Context(), tx, f.id, f.f.head.Load(), anchor)
		defer scope.record.clear()
		if err != nil {
			t.Fatal(err)
		}
		command, _, err := scope.record.decode(f.id)
		if err != nil {
			t.Fatal(err)
		}
		operator := supportarchive.OperatorBinding{RequesterHash: scope.record.actor, GrantIncarnation: scope.record.incarnation, UntilMs: scope.until}
		live := supportarchive.LiveBinding{TargetDevice: command.TargetDevice, KeyThumbprint: command.KeyThumbprint,
			AuthorizationBinding: command.AuthorizationBinding, SecurityEpoch: command.SecurityEpoch, RevocationFloor: command.RevocationFloor,
			UntilMs: anchor.Add(4 * time.Second).UnixMilli()}
		issuedAt := anchor.Add(500 * time.Millisecond)
		compact, err := policy.IssueSupportArchivePermit(command, string(scope.record.approval), f.policy.configRoots, f.policy.kid, f.policy.key, live, operator, issuedAt)
		if err != nil {
			t.Fatal(err)
		}
		verified, err := policy.VerifySupportArchivePermit(compact, string(scope.record.approval), command, live, operator, f.policy.configRoots, f.policy.policyRoots, issuedAt)
		if err != nil {
			t.Fatal(err)
		}
		// If record advances p_at and the nested fence also adds transaction
		// elapsed, this valid four-second first permit is incorrectly expired.
		if _, err = tx.ExecContext(t.Context(), `SELECT pg_sleep(2.5)`); err != nil {
			t.Fatal(err)
		}
		var recorded bool
		if err = tx.QueryRowContext(t.Context(), `SELECT managed_support_archive_policy_record($1,$2,$3,$4,$5,$6,$7,$8)`,
			f.id, f.f.head.Load(), anchor.UnixMilli(), scope.record.requestHash, scope.record.approvalHash, []byte(compact),
			verified.Claims.IssuedAtMs, verified.Claims.ExpiresAtMs).Scan(&recorded); err != nil || !recorded {
			t.Fatal("nested elapsed duplicated", err)
		}
		if err = tx.Commit(); err != nil {
			t.Fatal(err)
		}
		f.policy.key = nil
		again, created, err := f.policy.issue(t.Context(), f.id, anchor.Add(3*time.Second))
		if err != nil || created || again.Compact != compact {
			t.Fatal("exact short first retry", err)
		}
		f.statePolicy(t, 1, 1)
	})
}
