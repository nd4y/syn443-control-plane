//go:build postgres

package deviceprovisioning

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/catalog"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/nd4y/syn443-control-plane/internal/supportarchive"
)

type archiveAdmissionFixture struct {
	f       *statusRuntimeAdmissionFixture
	owner   *ArchiveOwnerAdmission
	id      string
	request supportarchive.Request
}

func newArchiveAdmissionFixture(t *testing.T) *archiveAdmissionFixture {
	t.Helper()
	f := newStatusRuntimeAdmissionFixture(t)
	if _, err := fixtureOwner.Exec(ArchiveAdmissionSchema); err != nil {
		t.Fatal("install isolated owner admission schema", err)
	}
	f.grant(t, supportarchive.RequestGrant, f.n.target.Device, f.n.f.now.Add(time.Hour))
	store, err := enrollment.NewStore(fixtureOwner, bytes.Repeat([]byte{91}, 32))
	if err != nil {
		t.Fatal(err)
	}
	owner, err := NewArchiveOwnerAdmission(store, f.n.f.v, f.control.Origin, f.control.AssuranceACR, func(context.Context) (int64, error) { return f.head.Load(), nil })
	if err != nil {
		t.Fatal(err)
	}
	requestID := identity.Hash([]byte("synthetic closed owner archive admission"))
	return &archiveAdmissionFixture{f, owner, archiveCommandID(f.n.actor.ID, requestID), supportarchive.Request{SchemaVersion: 1, Action: supportarchive.UploadAction, TargetDevice: f.n.target.Device, TTLSeconds: 300}}
}
func (f *archiveAdmissionFixture) receipt(t *testing.T, action string, request supportarchive.Request) (invitation.Receipt, []byte) {
	t.Helper()
	requestID := identity.Hash([]byte("synthetic closed owner archive admission"))
	return f.receiptFor(t, action, request, requestID)
}

func (f *archiveAdmissionFixture) receiptFor(t *testing.T, action string, request supportarchive.Request, requestID string) (invitation.Receipt, []byte) {
	t.Helper()
	body, token, _ := configurationCall(t, f.f.n, f.f.control, action, requestID, request)
	body, err := policy.Canonical(body)
	if err != nil {
		t.Fatal(err)
	}
	proof := signed(t, f.f.n.f.key, f.f.control.Origin+"/v1/control/action", token, "", body, f.f.n.f.now)
	original := invitation.Receipt{Token: token, Proof: proof, URI: f.f.control.Origin + "/v1/control/action", Body: body, AcceptedAt: f.f.n.f.now.Unix()}
	return original, f.seal(t, original, archiveAdmissionAAD(archiveCommandID(f.f.n.actor.ID, requestID)))
}
func (f *archiveAdmissionFixture) seal(t *testing.T, r invitation.Receipt, aad string) []byte {
	t.Helper()
	raw, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(raw)
	return f.owner.store.Seal(raw, aad)
}
func (f *archiveAdmissionFixture) admit(t *testing.T) ArchiveAdmissionView {
	t.Helper()
	_, sealed := f.receipt(t, supportarchive.RequestGrant, f.request)
	view, err := f.owner.Admit(t.Context(), f.id, sealed, f.f.n.f.now)
	if err != nil {
		t.Fatal("actual verified owner admission", err)
	}
	return view
}
func (f *archiveAdmissionFixture) counts(t *testing.T, commands, proofs, audits int) {
	t.Helper()
	var c, p, a int
	err := fixtureOwner.QueryRow(`SELECT (SELECT count(*) FROM managed_support_archive_commands WHERE id=$1),
  (SELECT count(*) FROM managed_support_archive_admission_proofs WHERE command_id=$1),
  (SELECT count(*) FROM catalog_audit WHERE action='support.archive.request' AND after_hash=$1)`, f.id).Scan(&c, &p, &a)
	if err != nil || c != commands || p != proofs || a != audits {
		t.Fatal("wrong durable archive admission counts", c, p, a, err)
	}
}

func TestSupportArchiveOwnerAdmissionPreservesFirstCanonicalRequest(t *testing.T) {
	f := newArchiveAdmissionFixture(t)
	original, sealed := f.receipt(t, supportarchive.RequestGrant, f.request)
	first, err := f.owner.Admit(t.Context(), f.id, sealed, f.f.n.f.now)
	if err != nil {
		t.Fatal(err)
	}
	retrySeal := f.seal(t, original, archiveAdmissionAAD(f.id))
	if bytes.Equal(sealed, retrySeal) {
		t.Fatal("fixture did not produce independent AEAD nonces")
	}
	again, err := f.owner.Admit(t.Context(), f.id, retrySeal, f.f.n.f.now.Add(time.Second))
	if err != nil || first != again {
		t.Fatal("retry replaced first metadata", err)
	}
	var saved, input []byte
	var hash string
	if err = fixtureOwner.QueryRow(`SELECT p.receipt,c.input,a.receipt_hash FROM managed_support_archive_commands c
  JOIN managed_support_archive_admissions a ON a.command_id=c.id JOIN managed_support_archive_admission_proofs p ON p.command_id=c.id WHERE c.id=$1`, f.id).Scan(&saved, &input, &hash); err != nil {
		t.Fatal(err)
	}
	var env invitation.Envelope
	if identity.DecodeConfiguration(original.Body, &env) != nil || !bytes.Equal(saved, sealed) || !bytes.Equal(input, env.Payload) || hash != identity.Hash(sealed) {
		t.Fatal("first proof or exact payload changed")
	}
	changed := f.request
	changed.TTLSeconds++
	_, sealed = f.receipt(t, supportarchive.RequestGrant, changed)
	if _, err = f.owner.Admit(t.Context(), f.id, sealed, f.f.n.f.now.Add(time.Second)); !errors.Is(err, enrollment.ErrConflict) {
		t.Fatal("changed canonical payload did not conflict", err)
	}
	f.counts(t, 1, 1, 2)
	if _, err = fixtureOwner.Exec(`UPDATE managed_support_archive_commands SET expires_at_ms=expires_at_ms+1000 WHERE id=$1`, f.id); err == nil {
		t.Fatal("immutable command changed")
	}
	if _, err = fixtureOwner.Exec(`UPDATE managed_support_archive_admissions SET admission_until_ms=admission_until_ms+1 WHERE command_id=$1`, f.id); err == nil {
		t.Fatal("immutable lineage changed")
	}
	if _, err = fixtureOwner.Exec(`UPDATE managed_support_archive_admission_proofs SET receipt=$2 WHERE command_id=$1`, f.id, retrySeal); err == nil {
		t.Fatal("first ciphertext replaced")
	}
}

func TestSupportArchiveOwnerAdmissionAuthenticatesOriginalPurpose(t *testing.T) {
	for _, kind := range []string{"aad", "purpose", "body", "canonical", "mfa", "principal", "scope", "holder"} {
		t.Run(kind, func(t *testing.T) {
			f := newArchiveAdmissionFixture(t)
			original, sealed := f.receipt(t, supportarchive.RequestGrant, f.request)
			switch kind {
			case "aad":
				sealed = f.seal(t, original, supportReconnectAdmissionAAD(f.id))
			case "purpose":
				_, sealed = f.receipt(t, "support.reconnect.suggest", f.request)
			case "body":
				original.Body = bytes.Replace(original.Body, []byte(`"ttlSeconds":300`), []byte(`"ttlSeconds":301`), 1)
				sealed = f.seal(t, original, archiveAdmissionAAD(f.id))
			case "canonical":
				original.Body = append([]byte(" "), original.Body...)
				original.Proof = signed(t, f.f.n.f.key, original.URI, original.Token, "", original.Body, f.f.n.f.now)
				sealed = f.seal(t, original, archiveAdmissionAAD(f.id))
			case "mfa":
				f.f.n.f.v.p.AuthTime = f.f.n.f.now.Add(-time.Hour).Unix()
			case "principal":
				f.f.n.f.v.p.Expires = f.f.n.f.now.Unix()
			case "scope":
				f.f.n.f.v.p.Scope = ""
			case "holder":
				f.f.n.f.v.p.Thumbprint = identity.Hash([]byte("synthetic foreign archive holder"))
			}
			if _, err := f.owner.Admit(t.Context(), f.id, sealed, f.f.n.f.now); !errors.Is(err, enrollment.ErrDenied) {
				t.Fatal("unverified original admitted", err)
			}
			f.counts(t, 0, 0, 0)
		})
	}
}

func TestSupportArchiveOwnerAdmissionRevalidatesOriginalGrant(t *testing.T) {
	for _, kind := range []string{"revoked", "regranted", "epoch", "device", "short", "expired"} {
		t.Run(kind, func(t *testing.T) {
			f := newArchiveAdmissionFixture(t)
			_, sealed := f.receipt(t, supportarchive.RequestGrant, f.request)
			at := f.f.n.f.now.Add(time.Second)
			if kind == "expired" {
				at = f.f.n.f.now.Add(80 * time.Second)
				if _, err := fixtureOwner.Exec(`UPDATE catalog_acl SET expires=$3 WHERE actor=$1 AND action='support.archive.request' AND target_id=$2`, f.f.n.actor.ID, f.request.TargetDevice, at.Unix()); err != nil {
					t.Fatal(err)
				}
			}
			if kind != "short" {
				f.admit(t)
			}
			switch kind {
			case "revoked", "regranted":
				if _, err := fixtureOwner.Exec(`DELETE FROM catalog_acl WHERE actor=$1 AND action='support.archive.request' AND target_id=$2`, f.f.n.actor.ID, f.request.TargetDevice); err != nil {
					t.Fatal(err)
				}
				if kind == "regranted" {
					f.f.grant(t, supportarchive.RequestGrant, f.request.TargetDevice, f.f.n.f.now.Add(time.Hour))
				}
			case "epoch":
				f.f.head.Add(1)
			case "device":
				if _, err := fixtureOwner.Exec(`UPDATE identity_devices SET active=false WHERE id=$1`, f.request.TargetDevice); err != nil {
					t.Fatal(err)
				}
			case "short":
				if _, err := fixtureOwner.Exec(`UPDATE catalog_acl SET expires=$3 WHERE actor=$1 AND action='support.archive.request' AND target_id=$2`, f.f.n.actor.ID, f.request.TargetDevice, f.f.n.f.now.Add(59*time.Second).Unix()); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := f.owner.Admit(t.Context(), f.id, sealed, at); !errors.Is(err, enrollment.ErrDenied) {
				t.Fatal("rotated or short authority admitted", err)
			}
			if kind == "short" {
				f.counts(t, 0, 0, 0)
			} else {
				f.counts(t, 1, 1, 1)
			}
		})
	}
}

func TestSupportArchiveOwnerAdmissionAuditFailureRollsBack(t *testing.T) {
	for _, mode := range []string{"raise", "drop", "deferred"} {
		t.Run(mode, func(t *testing.T) {
			f := newArchiveAdmissionFixture(t)
			body := `IF NEW.action='support.archive.request' THEN RAISE EXCEPTION 'synthetic archive audit rejection'; END IF; RETURN NEW;`
			if mode == "drop" {
				body = `IF NEW.action='support.archive.request' THEN RETURN NULL; END IF; RETURN NEW;`
			}
			if _, err := fixtureOwner.Exec(`CREATE OR REPLACE FUNCTION archive_fixture_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN ` + body + ` END $$`); err != nil {
				t.Fatal(err)
			}
			trigger := `CREATE TRIGGER archive_fixture_audit BEFORE INSERT ON catalog_audit FOR EACH ROW EXECUTE FUNCTION archive_fixture_audit()`
			if mode == "deferred" {
				trigger = `CREATE CONSTRAINT TRIGGER archive_fixture_audit AFTER INSERT ON catalog_audit DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION archive_fixture_audit()`
			}
			if _, err := fixtureOwner.Exec(trigger); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				_, err := fixtureOwner.Exec(`DROP TRIGGER IF EXISTS archive_fixture_audit ON catalog_audit; DROP FUNCTION IF EXISTS archive_fixture_audit()`)
				if err != nil {
					t.Error(err)
				}
			})
			_, sealed := f.receipt(t, supportarchive.RequestGrant, f.request)
			if _, err := f.owner.Admit(t.Context(), f.id, sealed, f.f.n.f.now); !errors.Is(err, enrollment.ErrUnavailable) {
				t.Fatal("missing audit did not fail closed", err)
			}
			f.counts(t, 0, 0, 0)
		})
	}
}

func TestSupportArchiveOwnerAdmissionProofExpiryKeepsLineage(t *testing.T) {
	f := newArchiveAdmissionFixture(t)
	f.f.n.f.v.p.Expires = f.f.n.f.now.Add(80 * time.Second).Unix()
	first := f.admit(t)
	var firstCiphertext []byte
	if err := fixtureOwner.QueryRow(`SELECT receipt FROM managed_support_archive_admission_proofs WHERE command_id=$1`, f.id).Scan(&firstCiphertext); err != nil {
		t.Fatal(err)
	}
	if first.AdmissionUntilMs != f.f.n.f.v.p.Expires*1000 || first.Command.ExpiresAtMs-first.Command.RequestedAtMs != 300000 {
		t.Fatal("proof did not use shortest principal deadline")
	}
	before := time.UnixMilli(first.AdmissionUntilMs - 1)
	if n, err := PruneArchiveAdmissionProofs(t.Context(), fixtureOwner, before, 1); err != nil || n != 0 {
		t.Fatal("early proof purge", n, err)
	}
	if _, err := fixtureOwner.Exec(`CREATE OR REPLACE FUNCTION archive_fixture_purge_audit() RETURNS trigger LANGUAGE plpgsql AS $$
 BEGIN IF NEW.action='support.archive.proof.purge' THEN RETURN NULL; END IF; RETURN NEW; END $$;
 CREATE TRIGGER archive_fixture_purge_audit BEFORE INSERT ON catalog_audit FOR EACH ROW EXECUTE FUNCTION archive_fixture_purge_audit()`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, err := fixtureOwner.Exec(`DROP TRIGGER IF EXISTS archive_fixture_purge_audit ON catalog_audit; DROP FUNCTION IF EXISTS archive_fixture_purge_audit()`)
		if err != nil {
			t.Error(err)
		}
	})
	if n, err := PruneArchiveAdmissionProofs(t.Context(), fixtureOwner, time.UnixMilli(first.AdmissionUntilMs), 1); n != 0 || !errors.Is(err, enrollment.ErrUnavailable) {
		t.Fatal("proof purge omitted required audit", n, err)
	}
	f.counts(t, 1, 1, 1)
	if _, err := fixtureOwner.Exec(`DROP TRIGGER archive_fixture_purge_audit ON catalog_audit`); err != nil {
		t.Fatal(err)
	}
	if n, err := PruneArchiveAdmissionProofs(t.Context(), fixtureOwner, time.UnixMilli(first.AdmissionUntilMs), 1); err != nil || n != 1 {
		t.Fatal("deadline proof purge", n, err)
	}
	f.counts(t, 1, 0, 1)
	if _, err := fixtureOwner.Exec(`INSERT INTO managed_support_archive_admission_proofs VALUES($1,$2)`, f.id, firstCiphertext); err == nil {
		t.Fatal("expired proof resurrected outside its original admission transaction")
	}
	// A new authenticated receipt for identical body cannot recreate the first
	// proof or renew its deadline even though the original command is live.
	f.f.n.f.now = f.f.n.f.now.Add(81 * time.Second)
	f.f.n.f.v.p.Expires = f.f.n.f.now.Add(time.Hour).Unix()
	f.f.n.f.v.p.AuthTime = f.f.n.f.now.Unix()
	retry := f.admit(t)
	if retry != first {
		t.Fatal("proof expiry reset immutable admission")
	}
	f.counts(t, 1, 0, 2)
	var lineage, audit int
	if err := fixtureOwner.QueryRow(`SELECT (SELECT count(*) FROM managed_support_archive_admissions WHERE command_id=$1),
  (SELECT count(*) FROM catalog_audit WHERE action='support.archive.proof.purge' AND request_id=$1)`, f.id).Scan(&lineage, &audit); err != nil || lineage != 1 || audit != 1 {
		t.Fatal("purge lost lineage or audit", err)
	}
	for _, db := range []*sql.DB{fixtureControl, fixtureDevice, fixtureSigner} {
		restricted, err := enrollment.NewStore(db, bytes.Repeat([]byte{91}, 32))
		if err != nil {
			t.Fatal(err)
		}
		denied, err := NewArchiveOwnerAdmission(restricted, f.f.n.f.v, f.f.control.Origin, f.f.control.AssuranceACR, f.owner.head)
		if err != nil {
			t.Fatal(err)
		}
		_, sealed := f.receipt(t, supportarchive.RequestGrant, f.request)
		if _, err = denied.Admit(t.Context(), f.id, sealed, f.f.n.f.now); !errors.Is(err, enrollment.ErrDenied) {
			t.Fatal("runtime owner use allowed", err)
		}
		if _, err = PruneArchiveAdmissionProofs(t.Context(), db, time.UnixMilli(first.AdmissionUntilMs), 1); !errors.Is(err, enrollment.ErrDenied) {
			t.Fatal("runtime purge allowed", err)
		}
		if _, err = db.Exec(`SELECT receipt FROM managed_support_archive_admission_proofs`); err == nil {
			t.Fatal("runtime read of proof allowed")
		}
	}
}

func TestSupportArchiveOwnerAdmissionConcurrentRetryAndLateEpoch(t *testing.T) {
	f := newArchiveAdmissionFixture(t)
	_, sealed := f.receipt(t, supportarchive.RequestGrant, f.request)
	holder, err := fixtureOwner.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Rollback()
	if _, err = holder.Exec(`SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "support-archive/"+f.id); err != nil {
		t.Fatal(err)
	}
	type answer struct {
		view ArchiveAdmissionView
		err  error
	}
	done := make(chan answer, 2)
	for range 2 {
		go func() { v, e := f.owner.Admit(t.Context(), f.id, sealed, f.f.n.f.now); done <- answer{v, e} }()
	}
	// Wait for actual advisory waiters rather than assuming goroutine timing.
	deadline := time.Now().Add(2 * time.Second)
	for {
		var waiting int
		err = fixtureOwner.QueryRow(`SELECT count(*) FROM pg_locks WHERE locktype='advisory' AND NOT granted`).Scan(&waiting)
		if err != nil {
			t.Fatal(err)
		}
		if waiting >= 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("archive contenders did not reach serialized lock")
		}
		time.Sleep(time.Millisecond)
	}
	if err = holder.Commit(); err != nil {
		t.Fatal(err)
	}
	a, b := <-done, <-done
	if a.err != nil || b.err != nil || a.view != b.view {
		t.Fatal("concurrent exact retry diverged", a.err, b.err)
	}
	f.counts(t, 1, 1, 2)
	// The head changes only after this transaction's audit becomes visible on
	// a separate connection. Durable work remains, public success is withheld.
	f.owner.head = func(ctx context.Context) (int64, error) {
		var n int
		err := fixtureOwner.QueryRowContext(ctx, `SELECT count(*) FROM catalog_audit WHERE action='support.archive.request' AND after_hash=$1`, f.id).Scan(&n)
		if n >= 3 {
			return f.f.head.Load() + 1, err
		}
		return f.f.head.Load(), err
	}
	if _, err = f.owner.Admit(t.Context(), f.id, sealed, f.f.n.f.now.Add(time.Second)); !errors.Is(err, enrollment.ErrUnavailable) {
		t.Fatal("late epoch emitted success", err)
	}
	f.counts(t, 1, 1, 3)
}

func TestSupportArchiveOwnerAdmissionBoundsConcurrentCommandsPerDevice(t *testing.T) {
	f := newArchiveAdmissionFixture(t)
	f.request.TTLSeconds = 60
	_, first := f.receipt(t, supportarchive.RequestGrant, f.request)
	secondID := identity.Hash([]byte("synthetic concurrent alternate archive admission"))
	_, second := f.receiptFor(t, supportarchive.RequestGrant, f.request, secondID)
	type candidate struct {
		id   string
		seal []byte
	}
	candidates := []candidate{{f.id, first}, {archiveCommandID(f.f.n.actor.ID, secondID), second}}
	block, err := fixtureOwner.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer block.Rollback()
	if _, err := block.Exec(`SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "support-archive/device/"+f.request.TargetDevice); err != nil {
		t.Fatal(err)
	}
	type outcome struct {
		entry candidate
		view  ArchiveAdmissionView
		err   error
	}
	results := make(chan outcome, len(candidates))
	for _, item := range candidates {
		go func() {
			view, err := f.owner.Admit(t.Context(), item.id, item.seal, f.f.n.f.now)
			results <- outcome{item, view, err}
		}()
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		var waiting int
		if err := fixtureOwner.QueryRow(`SELECT count(*) FROM pg_locks WHERE locktype='advisory' AND NOT granted`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting >= 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("both commands did not contend for the same device slot")
		}
		time.Sleep(time.Millisecond)
	}
	if err := block.Commit(); err != nil {
		t.Fatal(err)
	}
	a, b := <-results, <-results
	if a.err != nil {
		a, b = b, a
	}
	if a.err != nil || !errors.Is(b.err, enrollment.ErrConflict) || a.view.Command.CommandID != a.entry.id {
		t.Fatal("concurrent distinct requests escaped the device slot", a.err, b.err)
	}
	retry, err := f.owner.Admit(t.Context(), a.entry.id, a.entry.seal, f.f.n.f.now.Add(time.Second))
	if err != nil || retry != a.view {
		t.Fatal("device slot interrupted the exact original retry", err)
	}
	newTime := time.UnixMilli(a.view.AdmissionUntilMs)
	next, err := f.owner.Admit(t.Context(), b.entry.id, b.entry.seal, newTime)
	if err != nil || next.Command.CommandID != b.entry.id {
		t.Fatal("expiring the first archive did not release the device slot", err)
	}
}

func TestSupportArchiveOperatorBindsOriginalMFAProofAndScope(t *testing.T) {
	f := newArchiveAdmissionFixture(t)
	receipt, _ := f.receipt(t, supportarchive.RequestGrant, f.request)
	now := f.f.n.f.now
	control := f.f.control
	verify := func(r invitation.Receipt, at time.Time) (ArchiveOperatorScope, error) {
		return verifyArchiveOperator(context.Background(), control.Verifier, r, control.Origin, control.AssuranceACR, at)
	}
	var envelope invitation.Envelope
	if err := identity.DecodeConfiguration(receipt.Body, &envelope); err != nil {
		t.Fatal(err)
	}
	scope, err := verify(receipt, now)
	if err != nil || scope.Actor != f.f.n.actor.ID || scope.RequestID != envelope.RequestID ||
		scope.Device != f.request.TargetDevice || scope.CommandID != f.id || scope.TTLSeconds != f.request.TTLSeconds ||
		scope.PayloadHash != identity.Hash(envelope.Payload) || scope.BodyHash != identity.Hash(receipt.Body) ||
		scope.AcceptedAtMs != now.Unix()*1000 || scope.PrincipalUntilMs <= now.UnixMilli() ||
		scope.PrincipalUntilMs > (now.Unix()+180)*1000 {
		t.Fatal("original archive purpose lost", err)
	}
	for _, mutate := range []func(*invitation.Receipt){
		func(r *invitation.Receipt) { r.Body = append([]byte(" "), r.Body...) },
		func(r *invitation.Receipt) {
			r.Body = bytes.Replace(r.Body, []byte(`"ttlSeconds":300`), []byte(`"ttlSeconds":301`), 1)
		},
		func(r *invitation.Receipt) { r.URI = control.Origin + "/v1/control/other" },
	} {
		invalid := receipt
		mutate(&invalid)
		if scope, err := verify(invalid, now); !errors.Is(err, enrollment.ErrDenied) || scope != (ArchiveOperatorScope{}) {
			t.Fatal("mutated original admitted")
		}
	}
	if _, err := verify(receipt, now.Add(180*time.Second)); !errors.Is(err, enrollment.ErrDenied) {
		t.Fatal("expired original admitted")
	}
	f.f.n.f.v.p.ACR = "0"
	f.f.n.f.v.p.Methods = nil
	if _, err := verify(receipt, now); !errors.Is(err, catalog.ErrReauthentication) {
		t.Fatal("fresh MFA not required", err)
	}
	f.counts(t, 0, 0, 0)
}

func TestSupportArchiveOwnerAdmissionLeavesRuntimeDisabled(t *testing.T) {
	f := newArchiveAdmissionFixture(t)
	original, _ := f.receipt(t, supportarchive.RequestGrant, f.request)
	var zero ArchiveOwnerAdmission
	if _, err := zero.Admit(t.Context(), f.id, nil, f.f.n.f.now); !errors.Is(err, enrollment.ErrDenied) {
		t.Fatal("zero owner primitive did not fail closed", err)
	}
	for _, badTime := range []time.Time{time.Time{}, time.Date(1000000, 1, 1, 0, 0, 0, 0, time.UTC)} {
		if _, err := f.owner.Admit(t.Context(), f.id, nil, badTime); !errors.Is(err, enrollment.ErrDenied) {
			t.Fatal("unbounded admission clock", err)
		}
		if _, err := PruneArchiveAdmissionProofs(t.Context(), fixtureOwner, badTime, 1); !errors.Is(err, enrollment.ErrDenied) {
			t.Fatal("unbounded proof cutoff", err)
		}
	}
	if _, err := f.f.control.Dispatch(t.Context(), original.Token, original.Proof, original.Body, f.f.n.f.now); err == nil {
		t.Fatal("owner prerequisite activated Control route")
	}
	if _, _, _, err := verifyConfigurationReceipt(t.Context(), f.f.n.f.v, original, f.f.control.Origin, f.f.control.AssuranceACR, f.f.n.f.now); err == nil {
		t.Fatal("ordinary receipt allowlist broadened")
	}
	if _, err := fixtureControl.Exec(ArchiveAdmissionSchema); err == nil {
		t.Fatal("restricted role installed owner migration")
	}
	for _, batch := range []int{0, 65} {
		if _, err := PruneArchiveAdmissionProofs(t.Context(), fixtureOwner, f.f.n.f.now, batch); err == nil {
			t.Fatal("unbounded proof maintenance")
		}
	}
	if strings.Contains(f.owner.String(), f.id) {
		t.Fatal("owner representation exposed admission")
	}
	f.counts(t, 0, 0, 0)
}
