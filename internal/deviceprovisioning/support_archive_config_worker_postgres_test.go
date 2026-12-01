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
	"github.com/nd4y/syn443-control-plane/internal/supportarchive"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusauthority"
)

type archiveConfigWorkerFixture struct {
	*archiveControlFixture
	publisher *ConfigurationPublisher
	head      supportstatusauthority.EpochHead
	at        time.Time
}

func newArchiveConfigWorkerFixture(t *testing.T) *archiveConfigWorkerFixture {
	t.Helper()
	f := newArchiveControlFixture(t)
	if _, err := fixtureOwner.Exec(archiveConfigWorkerSchema); err != nil {
		t.Fatal("explicit disposable restricted CONFIG schema", err)
	}
	store, err := enrollment.NewStore(fixtureSigner, bytes.Repeat([]byte{91}, 32))
	if err != nil {
		t.Fatal(err)
	}
	p := &ConfigurationPublisher{Store: store, Verifier: f.f.control.Verifier, Origin: f.f.control.Origin,
		AssuranceACR: f.f.control.AssuranceACR, KeyID: f.config.kid, Key: f.config.key, Roots: f.config.roots}
	view := archiveControlView(t, f.call(t, f.operation(), f.request))
	return &archiveConfigWorkerFixture{f, p, func(context.Context) (int64, error) { return f.f.head.Load(), nil }, time.UnixMilli(view.RequestedAtMs).Add(time.Second)}
}

func (f *archiveConfigWorkerFixture) candidate(t *testing.T) archiveConfigurationRecord {
	t.Helper()
	rows, err := fixtureSigner.Query(`SELECT command,input,device,actor,request_id,input_hash,request_hash,
 request_grant_incarnation,requested_at_ms,expires_at_ms,body_hash,receipt_hash,admitted_at_ms,admission_until_ms,receipt
 FROM managed_support_archive_config_candidates($1,$2)`, f.f.head.Load(), f.at.UnixMilli())
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	if !rows.Next() {
		t.Fatal("missing actual restricted candidate", rows.Err())
	}
	r, err := readArchiveConfigCandidate(rows)
	if err != nil || rows.Next() || rows.Err() != nil {
		t.Fatal("exact one candidate", err, rows.Err())
	}
	return r
}

func (f *archiveConfigWorkerFixture) approve(t *testing.T, candidate archiveConfigurationRecord) (ArchiveConfigurationView, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	started := time.Now()
	return f.publisher.approveSupportArchiveCandidate(ctx, candidate, func() time.Time { return f.at.Add(time.Since(started)) }, f.head)
}

func TestSupportArchiveConfigWorkerJoinsRestrictedControlAndRealPolicy(t *testing.T) {
	f := newArchiveConfigWorkerFixture(t)
	command, input, proof, body, hash, accepted, until := f.stored(t)
	if err := f.publisher.runSupportArchiveApproval(t.Context(), f.at, f.head); err != nil {
		t.Fatal("actual restricted CONFIG step", err)
	}
	f.state(t, 0, 1, 1)
	first := f.compact(t)
	a, b, c, d, e, g, h := f.stored(t)
	if !bytes.Equal(a, command) || !bytes.Equal(b, input) || len(c) != 0 || d != body || e != hash || g != accepted || h != until || len(proof) == 0 {
		t.Fatal("restricted signer changed first admission lineage")
	}
	view, err := f.issuer.Issue(t.Context(), f.id, f.at.Add(time.Second))
	if err != nil || view.Compact == "" || !bytes.Equal(first, f.compact(t)) {
		t.Fatal("real distinct POLICY could not verify restricted CONFIG", err)
	}
	f.policyState(t, 1, 1)
	if err = f.publisher.runSupportArchiveApproval(t.Context(), f.at.Add(2*time.Second), f.head); err != nil || !bytes.Equal(first, f.compact(t)) {
		t.Fatal("completed batch re-signed first approval", err)
	}
	f.state(t, 0, 1, 1)
}

func TestSupportArchiveConfigWorkerReopensOnlyExactOriginalProof(t *testing.T) {
	for _, mode := range []string{"ciphertext", "body-hash", "input", "accepted", "principal", "purpose"} {
		t.Run(mode, func(t *testing.T) {
			f := newArchiveConfigWorkerFixture(t)
			candidate := f.candidate(t)
			defer candidate.clear()
			switch mode {
			case "ciphertext":
				candidate.proof[len(candidate.proof)-1] ^= 1
			case "body-hash":
				candidate.bodyHash = identity.Hash([]byte("synthetic changed original body"))
			case "input":
				candidate.input = bytes.Replace(candidate.input, []byte(`"ttlSeconds":300`), []byte(`"ttlSeconds":301`), 1)
			case "accepted":
				candidate.accepted += 1000
			case "principal":
				f.f.n.f.v.p.Scope = ""
			case "purpose":
				candidate.proof = f.publisher.Store.Seal([]byte("{}"), "support-reconnect/admission/v1/"+f.id)
				candidate.receiptHash = identity.Hash(candidate.proof)
			}
			if _, err := f.approve(t, candidate); !errors.Is(err, enrollment.ErrDenied) {
				t.Fatal("unverified first proof approved", mode, err)
			}
			f.state(t, 1, 0, 0)
		})
	}
	t.Run("verification-precedes-locks", func(t *testing.T) {
		f := newArchiveConfigWorkerFixture(t)
		candidate := f.candidate(t)
		defer candidate.clear()
		original := f.publisher.Verifier
		f.publisher.Verifier = reconnectConfigVerifierFunc(func(ctx context.Context, token string, now time.Time) (identity.Principal, error) {
			tx, err := fixtureOwner.BeginTx(ctx, nil)
			if err != nil {
				return identity.Principal{}, err
			}
			defer tx.Rollback()
			if _, err = tx.ExecContext(ctx, `SET LOCAL lock_timeout='250ms'`); err != nil {
				return identity.Principal{}, err
			}
			if _, err = tx.ExecContext(ctx, `SELECT id FROM managed_support_archive_commands WHERE id=$1 FOR UPDATE NOWAIT`, f.id); err != nil {
				return identity.Principal{}, err
			}
			if _, err = tx.ExecContext(ctx, `SELECT actor FROM catalog_acl WHERE actor=$1 AND action='support.archive.request' AND target_id=$2 FOR UPDATE NOWAIT`, f.f.n.actor.ID, f.request.TargetDevice); err != nil {
				return identity.Principal{}, err
			}
			return original.Verify(ctx, token, now)
		})
		if _, err := f.approve(t, candidate); err != nil {
			t.Fatal("OIDC executed under authority/command locks", err)
		}
		f.state(t, 0, 1, 1)
	})
}

func TestSupportArchiveConfigWorkerPreservesFirstRetryAndSerializesWorkers(t *testing.T) {
	f := newArchiveConfigWorkerFixture(t)
	candidate := f.candidate(t)
	defer candidate.clear()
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
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	started := time.Now()
	current := func() time.Time { return f.at.Add(time.Since(started)) }
	for range 2 {
		go func() {
			v, e := f.publisher.approveSupportArchiveCandidate(ctx, candidate, current, f.head)
			done <- answer{v, e}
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
			t.Fatal("CONFIG contenders did not serialize")
		}
		time.Sleep(time.Millisecond)
	}
	if err = holder.Commit(); err != nil {
		t.Fatal(err)
	}
	a, b := <-done, <-done
	if a.err != nil || b.err != nil || a.view != b.view {
		t.Fatal("first approval diverged", a.err, b.err)
	}
	f.at = time.UnixMilli(a.view.ApprovedAtMs).Add(200 * time.Millisecond)
	first := f.compact(t)
	// A different valid key is unusable with these roots. Exact retry must not
	// consult it by signing again, but must verify the first compact's signature.
	f.publisher.Key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	again, err := f.approve(t, candidate)
	if err != nil || again != a.view || !bytes.Equal(first, f.compact(t)) {
		t.Fatal("retry re-signed original", err)
	}
	f.state(t, 0, 1, 1)
}

func TestSupportArchiveConfigWorkerRejectsExpiredAndRotatedAuthority(t *testing.T) {
	for _, mode := range []string{"expiry", "revoke", "regrant", "floor", "epoch", "principal"} {
		t.Run(mode, func(t *testing.T) {
			f := newArchiveConfigWorkerFixture(t)
			candidate := f.candidate(t)
			defer candidate.clear()
			switch mode {
			case "expiry":
				f.at = time.UnixMilli(candidate.until)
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
			case "principal":
				f.f.n.f.v.p.Expires = f.at.Unix()
			}
			if _, err := f.approve(t, candidate); !errors.Is(err, enrollment.ErrDenied) {
				t.Fatal("obsolete original approved", mode, err)
			}
			if err := f.publisher.runSupportArchiveApproval(t.Context(), f.at, f.head); err != nil {
				t.Fatal("bounded stale batch", err)
			}
			f.state(t, 1, 0, 0)
			// Skipping an expired/withdrawn candidate is not proof retention.
			_, _, proof, _, _, _, _ := f.stored(t)
			if !bytes.Equal(proof, candidate.proof) {
				t.Fatal("worker implicitly pruned pending proof")
			}
		})
	}
	t.Run("expiry-while-command-lock-is-held", func(t *testing.T) {
		f := newArchiveConfigWorkerFixture(t)
		candidate := f.candidate(t)
		defer candidate.clear()
		f.at = time.UnixMilli(candidate.until - 1000)
		holder, err := fixtureOwner.BeginTx(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer holder.Rollback()
		if _, err = holder.Exec(`SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "support-archive/"+f.id); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { _, err := f.approve(t, candidate); done <- err }()
		deadline := time.Now().Add(time.Second)
		for {
			var waiting bool
			if err = fixtureOwner.QueryRow(`SELECT EXISTS(SELECT 1 FROM pg_locks WHERE locktype='advisory' AND NOT granted)`).Scan(&waiting); err != nil {
				t.Fatal(err)
			}
			if waiting {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("approval did not wait on command")
			}
			time.Sleep(time.Millisecond)
		}
		<-time.NewTimer(1100 * time.Millisecond).C
		if err = holder.Commit(); err != nil {
			t.Fatal(err)
		}
		if err = <-done; !errors.Is(err, enrollment.ErrDenied) {
			t.Fatal("lock wait extended original deadline", err)
		}
		f.state(t, 1, 0, 0)
	})
}

func TestSupportArchiveConfigWorkerAuditAndProofDeletionRollbackTogether(t *testing.T) {
	for _, mode := range []string{"audit-drop", "audit-rewrite", "audit-deferred", "proof-drop"} {
		t.Run(mode, func(t *testing.T) {
			f := newArchiveConfigWorkerFixture(t)
			candidate := f.candidate(t)
			defer candidate.clear()
			table, event, body := "catalog_audit", "INSERT", `IF NEW.action='support.archive.approve' THEN RETURN NULL; END IF; RETURN NEW;`
			if mode == "audit-rewrite" {
				body = `IF NEW.action='support.archive.approve' THEN NEW.before_hash=''; END IF; RETURN NEW;`
			}
			if mode == "audit-deferred" {
				body = `IF NEW.action='support.archive.approve' THEN RAISE EXCEPTION 'synthetic CONFIG commit failure'; END IF; RETURN NEW;`
			}
			if mode == "proof-drop" {
				table, event, body = "managed_support_archive_admission_proofs", "DELETE", `RETURN NULL;`
			}
			if _, err := fixtureOwner.Exec(`CREATE FUNCTION archive_worker_fixture_failure() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN ` + body + ` END $$`); err != nil {
				t.Fatal(err)
			}
			trigger := `CREATE TRIGGER archive_worker_fixture_failure BEFORE ` + event + ` ON ` + table + ` FOR EACH ROW EXECUTE FUNCTION archive_worker_fixture_failure()`
			if mode == "audit-deferred" {
				trigger = `CREATE CONSTRAINT TRIGGER archive_worker_fixture_failure AFTER INSERT ON catalog_audit DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION archive_worker_fixture_failure()`
			}
			if _, err := fixtureOwner.Exec(trigger); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if _, err := fixtureOwner.Exec(`DROP TRIGGER IF EXISTS archive_worker_fixture_failure ON ` + table + `; DROP FUNCTION IF EXISTS archive_worker_fixture_failure()`); err != nil {
					t.Error(err)
				}
			})
			if _, err := f.approve(t, candidate); !errors.Is(err, enrollment.ErrUnavailable) {
				t.Fatal("atomic failure was not unavailable", mode, err)
			}
			f.state(t, 1, 0, 0)
		})
	}
	t.Run("first-audit-required-on-retry", func(t *testing.T) {
		f := newArchiveConfigWorkerFixture(t)
		candidate := f.candidate(t)
		defer candidate.clear()
		if _, err := f.approve(t, candidate); err != nil {
			t.Fatal(err)
		}
		first := f.compact(t)
		if _, err := fixtureOwner.Exec(`DELETE FROM catalog_audit WHERE action='support.archive.approve' AND target=$1`, f.request.TargetDevice); err != nil {
			t.Fatal(err)
		}
		if _, err := f.approve(t, candidate); !errors.Is(err, enrollment.ErrUnavailable) {
			t.Fatal("missing first audit replayed", err)
		}
		if !bytes.Equal(first, f.compact(t)) {
			t.Fatal("missing audit replaced first approval")
		}
		f.state(t, 0, 1, 0)
	})
}

func TestSupportArchiveConfigWorkerFencesEpochAndDeadlineAcrossCommit(t *testing.T) {
	for _, mode := range []string{"precommit-epoch", "postcommit-epoch", "postcommit-deadline"} {
		t.Run(mode, func(t *testing.T) {
			f := newArchiveConfigWorkerFixture(t)
			candidate := f.candidate(t)
			defer candidate.clear()
			if mode == "postcommit-deadline" {
				f.at = time.UnixMilli(candidate.until - 1500)
			}
			finish := time.Now().Add(1600 * time.Millisecond)
			checks := 0
			f.head = func(ctx context.Context) (int64, error) {
				checks++
				var committed bool
				err := fixtureOwner.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM managed_support_archive_approvals WHERE command_id=$1)`, f.id).Scan(&committed)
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
				return f.f.head.Load(), nil
			}
			view, err := f.approve(t, candidate)
			want := enrollment.ErrUnavailable
			if mode == "precommit-epoch" {
				want = enrollment.ErrDenied
				f.state(t, 1, 0, 0)
			} else {
				f.state(t, 0, 1, 1)
			}
			if !errors.Is(err, want) || view != (ArchiveConfigurationView{}) {
				t.Fatal("late CONFIG result projected", mode, err)
			}
		})
	}
}

func TestSupportArchiveConfigWorkerRestrictsRolesAndSkipsExpiredCandidates(t *testing.T) {
	f := newArchiveConfigWorkerFixture(t)
	worker := &ConfigurationWorker{publisher: f.publisher}
	if worker.SupportArchiveApprovalEnabled() || worker.InstallSupportArchiveApproval(t.Context(), f.head) != nil || !worker.SupportArchiveApprovalEnabled() {
		t.Fatal("restricted archive CONFIG preflight failed")
	}
	if !errors.Is(worker.InstallSupportArchiveApproval(t.Context(), f.head), enrollment.ErrDenied) {
		t.Fatal("archive CONFIG worker installed twice")
	}
	candidate := f.candidate(t)
	defer candidate.clear()
	for _, db := range []*sql.DB{fixtureControl, fixtureDevice, fixtureSourceWorker, fixtureOwner} {
		rows, err := db.Query(`SELECT * FROM managed_support_archive_config_candidates($1,$2)`, f.f.head.Load(), f.at.UnixMilli())
		if err == nil {
			if rows.Next() {
				rows.Close()
				t.Fatal("foreign role obtained original proof")
			}
			rows.Close()
		}
		tx, err := db.BeginTx(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		var until int64
		err = tx.QueryRow(`SELECT authority_until_ms FROM managed_support_archive_config_fence($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`, candidate.configArgs(f.f.head.Load(), f.at)...).Scan(&until)
		if err == nil {
			tx.Rollback()
			t.Fatal("foreign role fenced CONFIG")
		}
		tx.Rollback()
		args := append(candidate.configArgs(f.f.head.Load(), f.at), f.at.UnixMilli(), candidate.until, []byte("synthetic-invalid-approval"))
		var saved bool
		if err = db.QueryRow(`SELECT managed_support_archive_config_record($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)`, args...).Scan(&saved); err == nil {
			t.Fatal("foreign role recorded CONFIG")
		}
	}
	for _, query := range []string{`SELECT receipt FROM managed_support_archive_admission_proofs`, `SELECT approval FROM managed_support_archive_approvals`,
		`DELETE FROM managed_support_archive_admission_proofs`, `SELECT * FROM managed_support_archive_control_authority('synthetic','synthetic',1,1)`} {
		if _, err := fixtureSigner.Exec(query); err == nil {
			t.Fatal("publisher acquired raw/private grant")
		}
	}
	if _, err := fixtureSigner.Exec(`SELECT * FROM managed_support_archive_control_revalidate($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, candidate.actor, candidate.requestID, candidate.device, candidate.inputHash, candidate.bodyHash, 300, candidate.accepted, candidate.until, f.f.head.Load(), f.at.UnixMilli()); err == nil {
		t.Fatal("publisher became Control caller")
	}
	var count int
	if err := fixtureSigner.QueryRow(`SELECT count(*) FROM managed_support_archive_config_candidates($1,$2)`, f.f.head.Load(), candidate.until).Scan(&count); err != nil || count != 0 {
		t.Fatal("expired candidate selected", count, err)
	}
	f.state(t, 1, 0, 0)
}

func TestSupportArchiveConfigWorkerSeparatesConfigAndPolicySigners(t *testing.T) {
	for _, mode := range []string{"wrong-config-key", "policy-roots", "cross-purpose"} {
		t.Run(mode, func(t *testing.T) {
			f := newArchiveConfigWorkerFixture(t)
			candidate := f.candidate(t)
			defer candidate.clear()
			switch mode {
			case "wrong-config-key":
				f.publisher.Key = f.issuer.key
			case "policy-roots":
				f.publisher.Roots = f.issuer.policyRoots
			case "cross-purpose":
				candidate.command = bytes.Replace(candidate.command, []byte(supportarchive.UploadAction), []byte("runtime.reconnect.suggest.v1"), 1)
			}
			if _, err := f.approve(t, candidate); !errors.Is(err, enrollment.ErrDenied) {
				t.Fatal("foreign signing purpose accepted", mode, err)
			}
			f.state(t, 1, 0, 0)
		})
	}
}
