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

type archiveConfigurationFixture struct {
	*archiveAdmissionFixture
	config *ArchiveOwnerConfiguration
}

func newArchiveConfigurationFixture(t *testing.T) *archiveConfigurationFixture {
	t.Helper()
	f := newArchiveAdmissionFixture(t)
	if _, err := fixtureOwner.Exec(ArchiveConfigurationSchema); err != nil {
		t.Fatal("install explicit owner CONFIG schema", err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	config, err := NewArchiveOwnerConfiguration(f.owner, "synthetic-archive-config", key, map[string]*ecdsa.PublicKey{"synthetic-archive-config": &key.PublicKey})
	if err != nil {
		t.Fatal(err)
	}
	return &archiveConfigurationFixture{f, config}
}

func (f *archiveConfigurationFixture) state(t *testing.T, proofs, approvals, audits int) {
	t.Helper()
	var p, a, u int
	err := fixtureOwner.QueryRow(`SELECT (SELECT count(*) FROM managed_support_archive_admission_proofs WHERE command_id=$1),
 (SELECT count(*) FROM managed_support_archive_approvals WHERE command_id=$1),
 (SELECT count(*) FROM catalog_audit WHERE action='support.archive.approve' AND target=$2)`, f.id, f.request.TargetDevice).Scan(&p, &a, &u)
	if err != nil || p != proofs || a != approvals || u != audits {
		t.Fatal("wrong CONFIG atomic state", p, a, u, err)
	}
}
func (f *archiveConfigurationFixture) compact(t *testing.T) []byte {
	t.Helper()
	var raw []byte
	if err := fixtureOwner.QueryRow(`SELECT approval FROM managed_support_archive_approvals WHERE command_id=$1`, f.id).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestSupportArchiveOwnerConfigurationSignsOriginalProofAtomically(t *testing.T) {
	f := newArchiveConfigurationFixture(t)
	f.f.n.f.v.p.Expires = f.f.n.f.now.Add(80 * time.Second).Unix()
	first := f.admit(t)
	var receiptHash string
	var incarnation int64
	if err := fixtureOwner.QueryRow(`SELECT a.receipt_hash,c.request_grant_incarnation FROM managed_support_archive_admissions a JOIN managed_support_archive_commands c ON c.id=a.command_id WHERE c.id=$1`, f.id).Scan(&receiptHash, &incarnation); err != nil {
		t.Fatal(err)
	}
	at := f.f.n.f.now.Add(time.Second)
	view, err := f.config.Approve(t.Context(), f.id, at)
	if err != nil || view.ExpiresAtMs != first.AdmissionUntilMs || view.ApprovedAtMs < at.UnixMilli() {
		t.Fatal("first CONFIG signature did not retain original shortest deadline", err)
	}
	compact := f.compact(t)
	claims, err := policy.VerifySupportArchiveApproval(string(compact), first.Command, supportarchive.OperatorBinding{RequesterHash: f.f.n.actor.ID, GrantIncarnation: incarnation, UntilMs: first.AdmissionUntilMs}, f.config.roots, time.UnixMilli(view.ApprovedAtMs))
	if err != nil || identity.Hash(compact) != view.ApprovalHash || claims.ExpiresAtMs != view.ExpiresAtMs {
		t.Fatal("stored CONFIG bytes fail independent verification", err)
	}
	var audited bool
	err = fixtureOwner.QueryRow(`SELECT count(*)=1 FROM catalog_audit WHERE actor=$1 AND action='support.archive.approve' AND target=$2 AND request_id=$3
 AND observed_at=$4 AND before_hash=$5 AND after_hash=$6 AND outcome='allowed'`, f.f.n.actor.ID, f.request.TargetDevice,
		identity.Hash([]byte("synthetic closed owner archive admission")), view.ApprovedAtMs/1000, receiptHash, view.ApprovalHash).Scan(&audited)
	if err != nil || !audited {
		t.Fatal("missing exact proof consumption audit", err)
	}
	f.state(t, 0, 1, 1)
	f.counts(t, 1, 0, 1)
}

func TestSupportArchiveOwnerConfigurationPreservesExactFirstRetry(t *testing.T) {
	f := newArchiveConfigurationFixture(t)
	first := f.admit(t)
	view, err := f.config.Approve(t.Context(), f.id, f.f.n.f.now.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	compact := f.compact(t)
	again, err := f.config.Approve(t.Context(), f.id, f.f.n.f.now.Add(2*time.Second))
	if err != nil || again != view || !bytes.Equal(compact, f.compact(t)) {
		t.Fatal("CONFIG retry replaced first bytes or timestamps", err)
	}
	f.state(t, 0, 1, 1)
	for _, query := range []string{`UPDATE managed_support_archive_approvals SET approval=approval WHERE command_id=$1`, `DELETE FROM managed_support_archive_approvals WHERE command_id=$1`} {
		if _, err = fixtureOwner.Exec(query, f.id); err == nil {
			t.Fatal("first CONFIG approval mutable")
		}
	}
	if _, err = f.config.Approve(t.Context(), f.id, time.UnixMilli(first.AdmissionUntilMs)); !errors.Is(err, enrollment.ErrDenied) {
		t.Fatal("expired CONFIG retry renewed authority", err)
	}
	f.state(t, 0, 1, 1)
}

func TestSupportArchiveOwnerConfigurationRejectsExpiredAndRotatedAuthority(t *testing.T) {
	for _, kind := range []string{"deadline", "principal", "revoked", "regranted", "epoch", "device", "floor", "retry-regrant"} {
		t.Run(kind, func(t *testing.T) {
			f := newArchiveConfigurationFixture(t)
			first := f.admit(t)
			at := f.f.n.f.now.Add(time.Second)
			approved := false
			if kind == "retry-regrant" {
				if _, err := f.config.Approve(t.Context(), f.id, at); err != nil {
					t.Fatal(err)
				}
				approved = true
			}
			switch kind {
			case "deadline":
				at = time.UnixMilli(first.AdmissionUntilMs)
			case "principal":
				f.f.n.f.v.p.Expires = at.Unix()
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
			}
			if _, err := f.config.Approve(t.Context(), f.id, at.Add(time.Millisecond)); !errors.Is(err, enrollment.ErrDenied) {
				t.Fatal("stale original authority signed or replayed", err)
			}
			if approved {
				f.state(t, 0, 1, 1)
			} else {
				f.state(t, 1, 0, 0)
			}
		})
	}
}

func TestSupportArchiveOwnerConfigurationReopensOnlyFirstProtectedProof(t *testing.T) {
	for _, kind := range []string{"wrong-box", "wrong-holder", "foreign-root", "malformed-key", "pruned"} {
		t.Run(kind, func(t *testing.T) {
			f := newArchiveConfigurationFixture(t)
			first := f.admit(t)
			at := f.f.n.f.now.Add(time.Second)
			proofs := 1
			switch kind {
			case "wrong-box":
				store, err := enrollment.NewStore(fixtureOwner, bytes.Repeat([]byte{92}, 32))
				if err != nil {
					t.Fatal(err)
				}
				f.owner.store = store
			case "wrong-holder":
				f.f.n.f.v.p.Thumbprint = identity.Hash([]byte("synthetic unrelated proof holder"))
			case "foreign-root":
				key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				f.config.roots = map[string]*ecdsa.PublicKey{f.config.kid: &key.PublicKey}
			case "malformed-key":
				f.config.key = &ecdsa.PrivateKey{}
			case "pruned":
				at = time.UnixMilli(first.AdmissionUntilMs)
				if n, err := PruneArchiveAdmissionProofs(t.Context(), fixtureOwner, at, 1); err != nil || n != 1 {
					t.Fatal("proof expiry prerequisite", err)
				}
				proofs = 0
			}
			if _, err := f.config.Approve(t.Context(), f.id, at); !errors.Is(err, enrollment.ErrDenied) {
				t.Fatal("first proof or configured trust was bypassed", err)
			}
			f.state(t, proofs, 0, 0)
		})
	}
}

func TestSupportArchiveOwnerConfigurationAuditAndConstraintFailuresRollback(t *testing.T) {
	for _, mode := range []string{"raise", "drop", "rewrite", "deferred"} {
		t.Run(mode, func(t *testing.T) {
			f := newArchiveConfigurationFixture(t)
			f.admit(t)
			body := `IF NEW.action='support.archive.approve' THEN RAISE EXCEPTION 'synthetic archive CONFIG audit rejection'; END IF; RETURN NEW;`
			if mode == "drop" {
				body = `IF NEW.action='support.archive.approve' THEN RETURN NULL; END IF; RETURN NEW;`
			}
			if mode == "rewrite" {
				body = `IF NEW.action='support.archive.approve' THEN NEW.before_hash=''; END IF; RETURN NEW;`
			}
			if _, err := fixtureOwner.Exec(`CREATE OR REPLACE FUNCTION archive_config_fixture_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN ` + body + ` END $$`); err != nil {
				t.Fatal(err)
			}
			trigger := `CREATE TRIGGER archive_config_fixture_audit BEFORE INSERT ON catalog_audit FOR EACH ROW EXECUTE FUNCTION archive_config_fixture_audit()`
			if mode == "deferred" {
				trigger = `CREATE CONSTRAINT TRIGGER archive_config_fixture_audit AFTER INSERT ON catalog_audit DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION archive_config_fixture_audit()`
			}
			if _, err := fixtureOwner.Exec(trigger); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if _, err := fixtureOwner.Exec(`DROP TRIGGER IF EXISTS archive_config_fixture_audit ON catalog_audit; DROP FUNCTION IF EXISTS archive_config_fixture_audit()`); err != nil {
					t.Error(err)
				}
			})
			if _, err := f.config.Approve(t.Context(), f.id, f.f.n.f.now.Add(time.Second)); !errors.Is(err, enrollment.ErrUnavailable) {
				t.Fatal("failed exact audit committed CONFIG", err)
			}
			f.state(t, 1, 0, 0)
			f.counts(t, 1, 1, 1)
		})
	}
}

func TestSupportArchiveOwnerConfigurationSerializesAndFencesCommit(t *testing.T) {
	t.Run("concurrent-first", func(t *testing.T) {
		f := newArchiveConfigurationFixture(t)
		f.admit(t)
		holder, err := fixtureOwner.BeginTx(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer holder.Rollback()
		if _, err = holder.Exec(`SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "support-archive/"+f.id); err != nil {
			t.Fatal(err)
		}
		type answer struct {
			view ArchiveConfigurationView
			err  error
		}
		done := make(chan answer, 2)
		for range 2 {
			go func() {
				v, e := f.config.Approve(t.Context(), f.id, f.f.n.f.now.Add(time.Second))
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
				t.Fatal("CONFIG contenders did not reach command serialization")
			}
			time.Sleep(time.Millisecond)
		}
		if err = holder.Commit(); err != nil {
			t.Fatal(err)
		}
		a, b := <-done, <-done
		if a.err != nil || b.err != nil || a.view != b.view {
			t.Fatal("concurrent first CONFIG diverged", a.err, b.err)
		}
		f.state(t, 0, 1, 1)
	})
	for _, kind := range []string{"epoch", "deadline"} {
		t.Run("postcommit-"+kind, func(t *testing.T) {
			f := newArchiveConfigurationFixture(t)
			first := f.admit(t)
			at := f.f.n.f.now.Add(time.Second)
			finish := time.Now()
			if kind == "deadline" {
				at = time.UnixMilli(first.AdmissionUntilMs - 2000)
				finish = time.Now().Add(2100 * time.Millisecond)
			}
			f.owner.head = func(ctx context.Context) (int64, error) {
				var count int
				err := fixtureOwner.QueryRowContext(ctx, `SELECT count(*) FROM managed_support_archive_approvals WHERE command_id=$1`, f.id).Scan(&count)
				if count == 1 {
					if kind == "epoch" {
						return f.f.head.Load() + 1, err
					}
					timer := time.NewTimer(time.Until(finish))
					defer timer.Stop()
					select {
					case <-timer.C:
					case <-ctx.Done():
						return 0, ctx.Err()
					}
				}
				return f.f.head.Load(), err
			}
			view, err := f.config.Approve(t.Context(), f.id, at)
			if !errors.Is(err, enrollment.ErrUnavailable) || view != (ArchiveConfigurationView{}) {
				t.Fatal("postcommit stale CONFIG success escaped", err)
			}
			f.state(t, 0, 1, 1)
		})
	}
}

func TestSupportArchiveOwnerConfigurationLeavesRuntimeRestricted(t *testing.T) {
	f := newArchiveConfigurationFixture(t)
	f.admit(t)
	var zero ArchiveOwnerConfiguration
	if _, err := zero.Approve(t.Context(), f.id, f.f.n.f.now); !errors.Is(err, enrollment.ErrDenied) {
		t.Fatal("zero CONFIG enabled", err)
	}
	for _, at := range []time.Time{time.Time{}, time.Date(1000000, 1, 1, 0, 0, 0, 0, time.UTC)} {
		if _, err := f.config.Approve(t.Context(), f.id, at); !errors.Is(err, enrollment.ErrDenied) {
			t.Fatal("unbounded CONFIG clock", err)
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
		config, err := NewArchiveOwnerConfiguration(admission, f.config.kid, f.config.key, f.config.roots)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = config.Approve(t.Context(), f.id, f.f.n.f.now.Add(time.Second)); !errors.Is(err, enrollment.ErrDenied) {
			t.Fatal("runtime role used owner CONFIG", err)
		}
		for _, query := range []string{`SELECT approval FROM managed_support_archive_approvals`, `DELETE FROM managed_support_archive_approvals`, `SELECT receipt FROM managed_support_archive_admission_proofs`} {
			if _, err = db.Exec(query); err == nil {
				t.Fatal("runtime direct archive access allowed")
			}
		}
		if _, err = db.Exec(ArchiveConfigurationSchema); err == nil {
			t.Fatal("runtime installed CONFIG schema")
		}
	}
	f.state(t, 1, 0, 0)
}
