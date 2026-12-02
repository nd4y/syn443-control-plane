//go:build postgres

package deviceprovisioning

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
	"github.com/nd4y/syn443-control-plane/internal/localtrial"
)

func TestLocalTrialAdmissionMetadataJoinsFirstProofAndAcknowledgedWitness(t *testing.T) {
	f := newTrialAdmissionFixture(t)
	f.witness(t)
	first := trialAdmissionView(t, f.call(t))
	before := trialLineageRow(t, first.AdmissionID)
	m, err := readLocalTrialAdmissionMetadata(t.Context(), fixtureSigner, f.epoch, first.AdmissionID, f.now())
	if err != nil {
		t.Fatal("restricted metadata read", err)
	}
	signer, err := enrollment.NewStore(fixtureSigner, bytes.Repeat([]byte{91}, 32))
	if err != nil {
		t.Fatal(err)
	}
	authenticated, err := readAuthenticatedLocalTrialAdmission(t.Context(), signer, f.control.Verifier, f.epoch, f.control.Origin, f.control.AssuranceACR, first.AdmissionID, f.now())
	if err != nil || authenticated != m {
		t.Fatal("projection did not bind original independently verified receipt", err)
	}
	if m.device != f.n.target.Device || m.key != f.n.target.Thumbprint || m.owner != f.n.target.Owner || m.grant != f.n.target.GrantHash ||
		m.sessionGeneration != 0 || m.baselineRevision != f.baseline.Revision || m.envelopeHash != f.envelopeHash ||
		m.contentHash != f.baseline.ContentHash || m.activationGeneration != 11 || m.epoch != 7 || m.policyEpoch != f.baseline.SecurityEpoch ||
		m.policyFloor != f.baseline.RevocationFloor || m.baselineNotBefore != f.baseline.NotBeforeMs || m.baselineOffline != f.baseline.OfflineUntilMs ||
		m.admittedUntil != first.ExpiresAtMs || m.until > m.admittedUntil || m.receiptHash == "" || m.lineageHash == "" {
		t.Fatal("projection changed exact acknowledged device baseline")
	}
	var receiptHash string
	var accepted, requested, incarnation, af, df int64
	if err := fixtureOwner.QueryRow(`SELECT a.original_receipt_hash,a.original_accepted_at_ms,a.requested_at_ms,a.incarnation,w.account_floor,w.device_floor
 FROM managed_local_trial_admissions a JOIN managed_local_trial_witnesses w ON w.id=a.witness_id WHERE a.id=$1`, first.AdmissionID).
		Scan(&receiptHash, &accepted, &requested, &incarnation, &af, &df); err != nil || m.receiptHash != receiptHash || m.acceptedAt != accepted || m.requestedAt != requested ||
		m.incarnation != incarnation || m.accountFloor != af || m.deviceFloor != df {
		t.Fatal("immutable original tuple changed", err)
	}
	if got := trialAdmissionView(t, f.call(t)); got != first {
		t.Fatal("fresh proof changed first admission")
	}
	retry, err := readLocalTrialAdmissionMetadata(t.Context(), fixtureSigner, f.epoch, first.AdmissionID, f.now())
	if err != nil || retry != m || !bytes.Equal(before, trialLineageRow(t, first.AdmissionID)) {
		t.Fatal("read or retry renewed metadata", err)
	}
	f.counts(t, 1, 1, 2)
}

func TestAuthenticatedLocalTrialAdmissionRechecksAuthorityAfterOIDC(t *testing.T) {
	f := newTrialAdmissionFixture(t)
	f.witness(t)
	first := trialAdmissionView(t, f.call(t))
	signer, err := enrollment.NewStore(fixtureSigner, bytes.Repeat([]byte{91}, 32))
	if err != nil {
		t.Fatal(err)
	}
	read := func(store *enrollment.Store, verifier invitation.Verifier) (localTrialAdmissionMetadata, error) {
		return readAuthenticatedLocalTrialAdmission(t.Context(), store, verifier, f.epoch, f.control.Origin, f.control.AssuranceACR, first.AdmissionID, f.now())
	}
	wrongKey, err := enrollment.NewStore(fixtureSigner, bytes.Repeat([]byte{92}, 32))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := read(wrongKey, f.control.Verifier); !errors.Is(err, enrollment.ErrDenied) || got != (localTrialAdmissionMetadata{}) {
		t.Fatal("wrong receipt key exposed admission metadata", err)
	}
	before := trialLineageRow(t, first.AdmissionID)
	changed := false
	verifier := reconnectConfigVerifierFunc(func(ctx context.Context, token string, now time.Time) (identity.Principal, error) {
		principal, verifyErr := f.control.Verifier.Verify(ctx, token, now)
		if verifyErr != nil {
			return identity.Principal{}, verifyErr
		}
		result, err := fixtureOwner.ExecContext(ctx, "UPDATE identity_sessions SET generation=generation+1 WHERE access_hash=$1 AND device=$2", identity.Hash([]byte(f.session.AccessToken)), f.n.target.Device)
		if err != nil {
			t.Fatal("could not advance device session while OIDC held no transaction", err)
		}
		rows, err := result.RowsAffected()
		if err != nil || rows != 1 {
			t.Fatal("expected the original device session", err)
		}
		changed = true
		return principal, nil
	})
	if got, err := read(signer, verifier); !errors.Is(err, enrollment.ErrDenied) || got != (localTrialAdmissionMetadata{}) || !changed {
		t.Fatal("previous device authority survived OIDC verification", err)
	}
	if !bytes.Equal(before, trialLineageRow(t, first.AdmissionID)) {
		t.Fatal("read replaced or renewed the original admission")
	}
}

func TestLocalTrialAdmissionMetadataRejectsCurrentAuthorityDrift(t *testing.T) {
	for _, name := range []string{"account", "device", "grant", "session", "generation", "activation", "account_floor", "device_floor", "epoch", "acl_regrant", "deadline"} {
		t.Run(name, func(t *testing.T) {
			f := newTrialAdmissionFixture(t)
			f.witness(t)
			first := trialAdmissionView(t, f.call(t))
			var err error
			switch name {
			case "account":
				_, err = fixtureOwner.Exec(`UPDATE identity_accounts SET enabled=false WHERE owner=$1`, f.n.target.Owner)
			case "device":
				_, err = fixtureOwner.Exec(`UPDATE identity_devices SET active=false WHERE id=$1`, f.n.target.Device)
			case "grant":
				_, err = fixtureOwner.Exec(`UPDATE identity_accounts SET grant_hash=$2 WHERE owner=$1`, f.n.target.Owner, identity.Hash([]byte("synthetic changed grant")))
			case "session":
				_, err = fixtureOwner.Exec(`UPDATE identity_sessions SET active=false WHERE device=$1`, f.n.target.Device)
			case "generation":
				_, err = fixtureOwner.Exec(`UPDATE identity_sessions SET generation=generation+1 WHERE device=$1`, f.n.target.Device)
			case "activation":
				_, err = fixtureOwner.Exec(`UPDATE identity_policy_activation SET policy_revision=policy_revision+1,active_policy_revision=active_policy_revision+1,activation_generation=activation_generation+1 WHERE device=$1`, f.n.target.Device)
			case "account_floor":
				_, err = fixtureOwner.Exec(`UPDATE managed_support_status_account_floors SET floor=floor+1 WHERE owner=$1`, f.n.target.Owner)
			case "device_floor":
				_, err = fixtureOwner.Exec(`UPDATE managed_support_status_device_floors SET floor=floor+1 WHERE device=$1`, f.n.target.Device)
			case "epoch":
				f.head.Store(8)
			case "acl_regrant":
				tx, e := fixtureOwner.BeginTx(t.Context(), nil)
				if e != nil {
					t.Fatal(e)
				}
				defer tx.Rollback()
				_, err = tx.Exec(`DELETE FROM catalog_acl WHERE actor=$1 AND action=$2 AND target_kind='device' AND target_id=$3`, f.n.actor.ID, localtrial.Action, f.n.target.Device)
				if err == nil {
					_, err = tx.Exec(`INSERT INTO catalog_acl(actor,action,target_kind,target_id,expires) VALUES($1,$2,'device',$3,$4)`, f.n.actor.ID, localtrial.Action, f.n.target.Device, f.n.f.now.Add(3*time.Minute).Unix())
				}
				if err == nil {
					err = tx.Commit()
				}
			case "deadline":
				f.offset.Add(time.UnixMilli(first.ExpiresAtMs).Sub(f.now()).Nanoseconds() + int64(time.Millisecond))
			}
			if err != nil {
				t.Fatal("synthetic supported authority transition", err)
			}
			if got, err := readLocalTrialAdmissionMetadata(t.Context(), fixtureSigner, f.epoch, first.AdmissionID, f.now()); !errors.Is(err, enrollment.ErrDenied) || got != (localTrialAdmissionMetadata{}) {
				t.Fatal("changed authority returned metadata", err)
			}
		})
	}
}

func TestLocalTrialAdmissionMetadataDeniesProoflessAndBrokenLineage(t *testing.T) {
	for _, name := range []string{"historical", "proof_absent", "lineage_audit"} {
		t.Run(name, func(t *testing.T) {
			f := newTrialAdmissionFixture(t)
			f.witness(t)
			first := trialAdmissionView(t, f.call(t))
			var err error
			switch name {
			case "historical":
				_, err = fixtureOwner.Exec(`WITH old AS (DELETE FROM managed_local_trial_admissions WHERE id=$1 RETURNING *)
 INSERT INTO managed_local_trial_admissions(id,actor,request_id,body_hash,intent_hash,witness_id,preview_id,preview_hash,incarnation,requested_at_ms,until_ms,audit_id)
 SELECT id,actor,request_id,body_hash,intent_hash,witness_id,preview_id,preview_hash,incarnation,requested_at_ms,until_ms,audit_id FROM old`, first.AdmissionID)
			case "proof_absent":
				_, err = fixtureOwner.Exec(`DELETE FROM managed_local_trial_admission_proofs WHERE admission_id=$1`, first.AdmissionID)
			case "lineage_audit":
				_, err = fixtureOwner.Exec(`UPDATE catalog_audit SET service_actor='syn443_source_worker' WHERE action='configuration.local-trial.lineage'`)
			}
			if err != nil {
				t.Fatal(err)
			}
			before := trialLineageRow(t, first.AdmissionID)
			if got, err := readLocalTrialAdmissionMetadata(t.Context(), fixtureSigner, f.epoch, first.AdmissionID, f.now()); !errors.Is(err, enrollment.ErrDenied) || got != (localTrialAdmissionMetadata{}) {
				t.Fatal("missing original custody adopted", err)
			}
			if !bytes.Equal(before, trialLineageRow(t, first.AdmissionID)) {
				t.Fatal("denied reader repaired original evidence")
			}
		})
	}
}

func TestLocalTrialAdmissionMetadataCountsDispatchAndFinalProofLockWait(t *testing.T) {
	for _, name := range []string{"dispatch", "proof_lock"} {
		t.Run(name, func(t *testing.T) {
			f := newTrialAdmissionFixture(t)
			f.witness(t)
			first := trialAdmissionView(t, f.call(t))
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			var holder *sql.Tx
			if name == "proof_lock" {
				var err error
				holder, err = fixtureOwner.BeginTx(ctx, nil)
				if err != nil {
					t.Fatal(err)
				}
				defer holder.Rollback()
				var id string
				if err = holder.QueryRowContext(ctx, `SELECT admission_id FROM managed_local_trial_admission_proofs WHERE admission_id=$1 FOR UPDATE`, first.AdmissionID).Scan(&id); err != nil {
					t.Fatal(err)
				}
			}
			tx, err := fixtureSigner.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			anchor := time.UnixMilli(first.ExpiresAtMs - 2000)
			if name == "dispatch" {
				if _, err = tx.ExecContext(ctx, `SELECT pg_sleep(2.1)`); err != nil {
					t.Fatal(err)
				}
				if got, err := lockLocalTrialAdmissionMetadata(ctx, tx, first.AdmissionID, f.head.Load(), anchor); !errors.Is(err, enrollment.ErrDenied) || got != (localTrialAdmissionMetadata{}) {
					t.Fatal("SQL dispatch wait renewed anchor", err)
				}
				return
			}
			var pid int
			if err = tx.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			started := time.Now()
			go func() {
				_, err := lockLocalTrialAdmissionMetadata(ctx, tx, first.AdmissionID, f.head.Load(), anchor)
				done <- err
			}()
			blocked := false
			for time.Since(started) < time.Second {
				if err = fixtureOwner.QueryRowContext(ctx, `SELECT cardinality(pg_blocking_pids($1))>0`, pid).Scan(&blocked); err != nil {
					t.Fatal(err)
				}
				if blocked {
					break
				}
				time.Sleep(15 * time.Millisecond)
			}
			if !blocked {
				t.Fatal("metadata reader did not wait on the final proof row")
			}
			select {
			case <-time.After(time.Until(started.Add(2100 * time.Millisecond))):
			case <-ctx.Done():
				t.Fatal("fixture timed out")
			}
			if err = holder.Rollback(); err != nil {
				t.Fatal(err)
			}
			if err = <-done; !errors.Is(err, enrollment.ErrDenied) {
				t.Fatal("metadata escaped after final lock expiry", err)
			}
		})
	}
}

func TestLocalTrialAdmissionMetadataWithholdsChangedPostCommitEpoch(t *testing.T) {
	for _, name := range []string{"epoch", "cancel"} {
		t.Run(name, func(t *testing.T) {
			f := newTrialAdmissionFixture(t)
			f.witness(t)
			first := trialAdmissionView(t, f.call(t))
			before := trialLineageRow(t, first.AdmissionID)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			calls := 0
			head := func(context.Context) (int64, error) {
				calls++
				if calls == 2 {
					if name == "epoch" {
						return 8, nil
					}
					cancel()
				}
				return 7, nil
			}
			if got, err := readLocalTrialAdmissionMetadata(ctx, fixtureSigner, head, first.AdmissionID, f.now()); !errors.Is(err, enrollment.ErrDenied) || got != (localTrialAdmissionMetadata{}) || calls != 2 {
				t.Fatal("late snapshot was exposed", err)
			}
			if !bytes.Equal(before, trialLineageRow(t, first.AdmissionID)) {
				t.Fatal("read mutated immutable lineage")
			}
		})
	}
}

func TestLocalTrialAdmissionMetadataExposesOnlyPublisherProjection(t *testing.T) {
	f := newTrialAdmissionFixture(t)
	f.witness(t)
	first := trialAdmissionView(t, f.call(t))
	for name, db := range map[string]*sql.DB{"publisher": fixtureSigner, "control": fixtureControl, "identity": fixtureDevice, "source": fixtureSourceWorker, "owner": fixtureOwner} {
		t.Run(name, func(t *testing.T) {
			got, err := readLocalTrialAdmissionMetadata(t.Context(), db, f.epoch, first.AdmissionID, f.now())
			if name == "publisher" {
				if err != nil || got.admission != first.AdmissionID {
					t.Fatal("publisher projection unavailable", err)
				}
			} else if !errors.Is(err, enrollment.ErrDenied) || got != (localTrialAdmissionMetadata{}) {
				t.Fatal("unrelated role read projection", err)
			}
			if name != "owner" {
				for _, table := range []string{"managed_local_trial_witnesses", "managed_local_trial_admissions", "managed_local_trial_admission_proofs"} {
					if _, err = db.Exec("SELECT * FROM " + table); err == nil {
						t.Fatal("projection role acquired raw custody")
					}
				}
			}
		})
	}
	if _, err := fixtureOwner.Exec(localtrial.AdmissionSchema); err != nil {
		t.Fatal("repeat explicit owner installation", err)
	}
	var n int
	if err := fixtureOwner.QueryRow(`SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
 WHERE n.nspname='public' AND p.proname='managed_local_trial_admission_metadata'
 AND pg_get_function_identity_arguments(p.oid)='p_id text, p_epoch bigint, p_anchor bigint'
 AND p.prosecdef AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
 AND has_function_privilege('syn443_identity_publisher',p.oid,'EXECUTE')
 AND NOT has_function_privilege('syn443_control_api',p.oid,'EXECUTE')
 AND NOT has_function_privilege('syn443_identity_api',p.oid,'EXECUTE')
 AND NOT has_function_privilege('syn443_source_worker',p.oid,'EXECUTE')`).Scan(&n); err != nil || n != 1 {
		t.Fatal("one exact restricted function expected", err)
	}
}
