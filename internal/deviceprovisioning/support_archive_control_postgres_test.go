//go:build postgres

package deviceprovisioning

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
	"github.com/nd4y/syn443-control-plane/internal/supportarchive"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusauthority"
)

type archiveControlFixture struct {
	*archivePolicyFixture
	backend ArchiveOperatorBackend
}

func newArchiveControlFixture(t *testing.T) *archiveControlFixture {
	t.Helper()
	f := newArchivePolicyFixture(t)
	if _, err := fixtureOwner.Exec(ArchiveControlSchema); err != nil {
		t.Fatal("isolated restricted archive Control schema", err)
	}
	// The restricted writer and independent CONFIG reader share only their
	// synthetic purpose-bound AEAD material, not the database role.
	store, err := enrollment.NewStore(fixtureControl, bytes.Repeat([]byte{91}, 32))
	if err != nil {
		t.Fatal(err)
	}
	f.f.control.Store = store
	backend, err := NewSupportArchiveOperator(store, func(context.Context) (int64, error) { return f.f.head.Load(), nil })
	if err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	f.f.api.Clock = func() time.Time { return f.f.n.f.now.Add(time.Since(started)) }
	f.f.control.SupportArchive = backend
	return &archiveControlFixture{f, backend}
}

func (f *archiveControlFixture) operation() string {
	return identity.Hash([]byte("synthetic closed owner archive admission"))
}
func (f *archiveControlFixture) httpRequest(t *testing.T, operation string, request supportarchive.Request) (*http.Request, invitation.Receipt) {
	t.Helper()
	original, _ := f.receiptFor(t, supportarchive.RequestGrant, request, operation)
	r := httptest.NewRequest(http.MethodPost, f.f.control.Origin+"/v1/control/action", bytes.NewReader(original.Body))
	r.RemoteAddr = "127.0.0.1:49002"
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Authorization", "DPoP "+original.Token)
	r.Header.Set("DPoP", original.Proof)
	return r, original
}
func (f *archiveControlFixture) call(t *testing.T, operation string, request supportarchive.Request) *httptest.ResponseRecorder {
	t.Helper()
	r, _ := f.httpRequest(t, operation, request)
	reply := httptest.NewRecorder()
	f.f.api.ServeHTTP(reply, r)
	return reply
}
func archiveControlView(t *testing.T, reply *httptest.ResponseRecorder) ArchiveOperatorView {
	t.Helper()
	var view ArchiveOperatorView
	var fields map[string]json.RawMessage
	if reply.Code != http.StatusOK || identity.DecodeConfiguration(reply.Body.Bytes(), &view) != nil || json.Unmarshal(reply.Body.Bytes(), &fields) != nil || len(fields) != 7 ||
		view.SchemaVersion != 1 || view.Action != supportarchive.UploadAction || view.State != "pending" || view.untilMs != 0 {
		t.Fatal("closed seven-field Control metadata", reply.Code)
	}
	return view
}
func (f *archiveControlFixture) input(t *testing.T) (ArchiveOperatorScope, []byte) {
	t.Helper()
	original, sealed := f.receipt(t, supportarchive.RequestGrant, f.request)
	scope, err := verifyArchiveOperator(t.Context(), f.f.control.Verifier, original, f.f.control.Origin, f.f.control.AssuranceACR, f.f.api.Clock())
	if err != nil {
		t.Fatal(err)
	}
	scope.SecurityEpoch = f.f.head.Load()
	scope.ObservedAtMs = f.f.api.Clock().UnixMilli()
	return scope, sealed
}
func (f *archiveControlFixture) stored(t *testing.T) (command, input, proof []byte, bodyHash, receiptHash string, accepted, until int64) {
	t.Helper()
	err := fixtureOwner.QueryRow(`SELECT c.command,c.input,p.receipt,a.body_hash,a.receipt_hash,a.admitted_at_ms,a.admission_until_ms
	 FROM managed_support_archive_commands c JOIN managed_support_archive_admissions a ON a.command_id=c.id
	 LEFT JOIN managed_support_archive_admission_proofs p ON p.command_id=c.id WHERE c.id=$1`, f.id).
		Scan(&command, &input, &proof, &bodyHash, &receiptHash, &accepted, &until)
	if err != nil {
		t.Fatal("read disposable first admission", err)
	}
	return
}

func TestSupportArchiveControlJoinsHTTPRestrictedAdmissionAndRealProducers(t *testing.T) {
	f := newArchiveControlFixture(t)
	r, original := f.httpRequest(t, f.operation(), f.request)
	first := httptest.NewRecorder()
	f.f.api.ServeHTTP(first, r)
	view := archiveControlView(t, first)
	if view.CommandID != f.id || view.TargetDevice != f.request.TargetDevice || view.ExpiresAtMs-view.RequestedAtMs != 300000 {
		t.Fatal("wrong actual command correlation")
	}
	command, input, proof, bodyHash, receiptHash, accepted, until := f.stored(t)
	cleartext, err := f.owner.store.Open(proof, archiveAdmissionAAD(f.id))
	defer clear(cleartext)
	var retained invitation.Receipt
	var envelope invitation.Envelope
	if err != nil || identity.DecodeConfiguration(cleartext, &retained) != nil || identity.DecodeConfiguration(original.Body, &envelope) != nil ||
		retained.Proof != original.Proof || !bytes.Equal(retained.Body, original.Body) || !bytes.Equal(input, envelope.Payload) ||
		bodyHash != identity.Hash(original.Body) || receiptHash != identity.Hash(proof) || accepted != retained.AcceptedAt*1000 || until > view.ExpiresAtMs {
		t.Fatal("first protected HTTP proof or exact bytes changed", err)
	}
	defer clear(retained.Body)
	c, err := supportarchive.DecodeCommand(command)
	if err != nil || c.CommandID != f.id {
		t.Fatal("canonical stored command", err)
	}
	checked, err := f.owner.verify(t.Context(), f.id, proof, time.UnixMilli(view.RequestedAtMs))
	if err != nil {
		t.Fatal("independent original verifier", err)
	}
	checked.clear()
	f.counts(t, 1, 1, 1)
	if _, err = f.config.Approve(t.Context(), f.id, time.UnixMilli(view.RequestedAtMs).Add(time.Second)); err != nil {
		t.Fatal("real CONFIG approval from restricted first receipt", err)
	}
	firstPermit, err := f.issuer.Issue(t.Context(), f.id, time.UnixMilli(view.RequestedAtMs).Add(2*time.Second))
	if err != nil {
		t.Fatal("distinct real POLICY issuance", err)
	}
	if firstPermit.Command != c || firstPermit.Compact == "" {
		t.Fatal("real producer altered original command")
	}
	f.policyState(t, 1, 1)
	_, _, gone, afterBody, afterReceipt, afterAccepted, afterUntil := f.stored(t)
	if len(gone) != 0 || afterBody != bodyHash || afterReceipt != receiptHash || afterAccepted != accepted || afterUntil != until {
		t.Fatal("CONFIG consumed immutable lineage instead of only first proof")
	}
}

func TestSupportArchiveControlPreservesExactRetryAndRejectsConflict(t *testing.T) {
	f := newArchiveControlFixture(t)
	r, _ := f.httpRequest(t, f.operation(), f.request)
	first := httptest.NewRecorder()
	f.f.api.ServeHTTP(first, r)
	view := archiveControlView(t, first)
	command, input, proof, body, hash, accepted, until := f.stored(t)
	// Reusing the HTTP DPoP is denied; an exact body with a fresh proof is an
	// idempotent request retry and never replaces the first protected receipt.
	firstRaw, err := f.owner.store.Open(proof, archiveAdmissionAAD(f.id))
	if err != nil {
		t.Fatal(err)
	}
	defer clear(firstRaw)
	var original invitation.Receipt
	if identity.DecodeConfiguration(firstRaw, &original) != nil {
		t.Fatal("original receipt")
	}
	defer clear(original.Body)
	r = httptest.NewRequest(http.MethodPost, f.f.control.Origin+"/v1/control/action", bytes.NewReader(original.Body))
	r.RemoteAddr = "127.0.0.1:49002"
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Authorization", "DPoP "+original.Token)
	r.Header.Set("DPoP", original.Proof)
	replayed := httptest.NewRecorder()
	f.f.api.ServeHTTP(replayed, r)
	if replayed.Code != http.StatusForbidden {
		t.Fatal("reused administrative DPoP accepted", replayed.Code)
	}
	retry := f.call(t, f.operation(), f.request)
	again := archiveControlView(t, retry)
	if again != view || !bytes.Equal(first.Body.Bytes(), retry.Body.Bytes()) {
		t.Fatal("retry changed immutable metadata")
	}
	changed := f.request
	changed.TTLSeconds++
	if reply := f.call(t, f.operation(), changed); reply.Code != http.StatusConflict {
		t.Fatal("changed exact body did not conflict", reply.Code)
	}
	a, b, c, d, e, g, h := f.stored(t)
	if !bytes.Equal(a, command) || !bytes.Equal(b, input) || !bytes.Equal(c, proof) || d != body || e != hash || g != accepted || h != until {
		t.Fatal("retry renewed first proof or lifetime")
	}
	f.counts(t, 1, 1, 2)
}

func TestSupportArchiveControlPreservesSubsecondRetryAndRejectsClockRollback(t *testing.T) {
	t.Run("fresh-proofs-within-one-second", func(t *testing.T) {
		f := newArchiveControlFixture(t)
		wall := f.f.n.f.now.Truncate(time.Second).Add(100 * time.Millisecond)
		f.f.api.Clock = func() time.Time { return wall }
		r, original := f.httpRequest(t, f.operation(), f.request)
		first := httptest.NewRecorder()
		f.f.api.ServeHTTP(first, r)
		view := archiveControlView(t, first)
		command, input, proof, body, hash, accepted, until := f.stored(t)
		if view.RequestedAtMs < wall.UnixMilli() {
			t.Fatal("archive request discarded the verified wall subsecond")
		}
		// Deterministic synthetic progression, without sleeping or replacing the
		// real catalog/SQL path. The new proof uses the same original second.
		wall = time.UnixMilli(view.RequestedAtMs).Add(200 * time.Millisecond)
		if wall.Unix() != original.AcceptedAt {
			t.Fatal("fixture did not retain the exact same request second")
		}
		r, second := f.httpRequest(t, f.operation(), f.request)
		if original.Proof == second.Proof || !bytes.Equal(original.Body, second.Body) {
			t.Fatal("fixture lacks distinct valid proofs for identical canonical bytes")
		}
		retry := httptest.NewRecorder()
		f.f.api.ServeHTTP(retry, r)
		if archiveControlView(t, retry) != view || !bytes.Equal(first.Body.Bytes(), retry.Body.Bytes()) {
			t.Fatal("same-second retry changed original metadata")
		}
		a, b, c, d, e, g, h := f.stored(t)
		if !bytes.Equal(a, command) || !bytes.Equal(b, input) || !bytes.Equal(c, proof) || d != body || e != hash || g != accepted || h != until {
			t.Fatal("same-second retry replaced original receipt or lifetime")
		}
		f.counts(t, 1, 1, 2)
	})
	t.Run("persisted-floor-ahead-of-wall", func(t *testing.T) {
		f := newArchiveControlFixture(t)
		wall := f.f.n.f.now.Truncate(time.Second).Add(400 * time.Millisecond)
		f.f.api.Clock = func() time.Time { return wall }
		if _, err := fixtureOwner.Exec(`UPDATE catalog_clock SET second=$1 WHERE id=true`, wall.Unix()+1); err != nil {
			t.Fatal(err)
		}
		var before int
		if err := fixtureOwner.QueryRow(`SELECT count(*) FROM catalog_proofs WHERE actor=$1`, f.f.n.actor.ID).Scan(&before); err != nil {
			t.Fatal(err)
		}
		calls := 0
		dispatch := f.f.api.Configurations
		f.f.api.Configurations = func(ctx context.Context, token, proof string, raw []byte, now time.Time) (any, error) {
			calls++
			return dispatch(ctx, token, proof, raw, now)
		}
		if reply := f.call(t, f.operation(), f.request); reply.Code != http.StatusForbidden || calls != 0 || bytes.Contains(reply.Body.Bytes(), []byte(f.id)) {
			t.Fatal("clock rollback reached archive admission", reply.Code, calls)
		}
		var after int
		if err := fixtureOwner.QueryRow(`SELECT count(*) FROM catalog_proofs WHERE actor=$1`, f.f.n.actor.ID).Scan(&after); err != nil || after != before+1 {
			t.Fatal("clock fixture did not pass actual administrative DPoP", err)
		}
		f.counts(t, 0, 0, 0)
	})
}

func TestSupportArchiveControlRejectsScopeSubstitutionAndForeignRoles(t *testing.T) {
	f := newArchiveControlFixture(t)
	scope, sealed := f.input(t)
	for _, mode := range []string{"body", "payload", "actor", "device", "ttl", "accepted", "principal", "epoch", "ciphertext", "wrong-purpose"} {
		t.Run(mode, func(t *testing.T) {
			changed, protected := scope, bytes.Clone(sealed)
			switch mode {
			case "body":
				changed.BodyHash = identity.Hash([]byte("synthetic foreign body"))
			case "payload":
				changed.PayloadHash = identity.Hash([]byte("synthetic foreign payload"))
			case "actor":
				changed.Actor = identity.Hash([]byte("synthetic foreign actor"))
			case "device":
				changed.Device = "synthetic-foreign-device"
			case "ttl":
				changed.TTLSeconds++
			case "accepted":
				changed.AcceptedAtMs++
			case "principal":
				changed.PrincipalUntilMs = changed.ObservedAtMs + 59000
			case "epoch":
				changed.SecurityEpoch++
			case "ciphertext":
				protected[len(protected)-1] ^= 1
			case "wrong-purpose":
				protected = f.owner.store.Seal([]byte("{}"), "synthetic-wrong-purpose")
			}
			tx, err := fixtureControl.BeginTx(t.Context(), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			if _, err = f.backend.Request(t.Context(), tx, changed, protected); !errors.Is(err, enrollment.ErrDenied) {
				t.Fatal("unbound scope reached admission", mode, err)
			}
			if err = tx.Rollback(); err != nil {
				t.Fatal(err)
			}
			f.counts(t, 0, 0, 0)
		})
	}
	for _, db := range []*sql.DB{fixtureOwner, fixtureDevice, fixtureSigner, fixtureSourceWorker} {
		tx, err := db.BeginTx(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		_, err = f.backend.Request(t.Context(), tx, scope, sealed)
		_ = tx.Rollback()
		if !errors.Is(err, enrollment.ErrDenied) {
			t.Fatal("foreign role reopened/admitted input", err)
		}
	}
	for _, query := range []string{`SELECT * FROM managed_support_archive_admission_proofs`, `INSERT INTO managed_support_archive_commands SELECT * FROM managed_support_archive_commands`,
		`SELECT * FROM managed_support_archive_control_authority('synthetic','synthetic',7,1)`} {
		if _, err := fixtureControl.Exec(query); err == nil {
			t.Fatal("direct custody/private helper grant")
		}
	}
	for _, db := range []*sql.DB{fixtureOwner, fixtureDevice, fixtureSigner, fixtureSourceWorker} {
		if _, err := db.Exec(`SELECT * FROM managed_support_archive_control_admit($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`, scope.Actor, scope.RequestID, scope.Device, scope.PayloadHash, scope.BodyHash, scope.TTLSeconds, scope.AcceptedAtMs, scope.PrincipalUntilMs, sealed, []byte("{}"), scope.SecurityEpoch, scope.ObservedAtMs); err == nil {
			t.Fatal("foreign raw SQL entry allowed")
		}
	}
	f.f.control.SupportArchive = nil
	if reply := f.call(t, f.operation(), f.request); reply.Code != http.StatusForbidden {
		t.Fatal("nil backend activated archive request", reply.Code)
	}
	f.counts(t, 0, 0, 0)
}

func TestSupportArchiveControlRevalidatesOriginalAuthorityWithoutAdoption(t *testing.T) {
	for _, mode := range []string{"revoke", "regrant", "floor", "epoch", "expiry", "mfa"} {
		t.Run(mode, func(t *testing.T) {
			f := newArchiveControlFixture(t)
			view := archiveControlView(t, f.call(t, f.operation(), f.request))
			command, input, proof, body, hash, accepted, until := f.stored(t)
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
			case "expiry":
				f.f.n.f.now = time.UnixMilli(view.ExpiresAtMs)
				// A fresh synthetic MFA session must still be rejected by the
				// original command deadline, rather than only the outer MFA gate.
				f.f.n.f.v.p.AuthTime = f.f.n.f.now.Unix()
			case "mfa":
				f.f.n.f.v.p.ACR = "0"
				f.f.n.f.v.p.Methods = nil
			}
			if reply := f.call(t, f.operation(), f.request); reply.Code != http.StatusForbidden {
				t.Fatal("obsolete original accepted", mode, reply.Code)
			}
			a, b, c, d, e, g, h := f.stored(t)
			if !bytes.Equal(a, command) || !bytes.Equal(b, input) || !bytes.Equal(c, proof) || d != body || e != hash || g != accepted || h != until {
				t.Fatal("denied original was adopted or renewed")
			}
			f.counts(t, 1, 1, 1)
		})
	}
}

func TestSupportArchiveControlSharesOwnerCapAndPreservesExpiredWindow(t *testing.T) {
	t.Run("owner-window-and-deadline", func(t *testing.T) {
		f := newArchiveControlFixture(t)
		f.request.TTLSeconds = 60
		first := f.admit(t)
		other := identity.Hash([]byte("synthetic later Control archive"))
		if reply := f.call(t, other, f.request); reply.Code != http.StatusConflict {
			t.Fatal("restricted path bypassed owner slot", reply.Code)
		}
		archiveControlView(t, f.call(t, f.operation(), f.request))
		f.f.n.f.now = time.UnixMilli(first.AdmissionUntilMs)
		view := archiveControlView(t, f.call(t, other, f.request))
		if view.CommandID != archiveCommandID(f.f.n.actor.ID, other) || view.ExpiresAtMs-view.RequestedAtMs != 60000 {
			t.Fatal("expired window failed bounded new request")
		}
	})
	t.Run("concurrent-owner-and-Control", func(t *testing.T) {
		f := newArchiveControlFixture(t)
		other := identity.Hash([]byte("synthetic competing owner archive"))
		_, sealed := f.receiptFor(t, supportarchive.RequestGrant, f.request, other)
		ownerID := archiveCommandID(f.f.n.actor.ID, other)
		r, _ := f.httpRequest(t, f.operation(), f.request)
		holder, err := fixtureOwner.BeginTx(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer holder.Rollback()
		if _, err = holder.Exec(`SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "support-archive/device/"+f.request.TargetDevice); err != nil {
			t.Fatal(err)
		}
		ownerDone := make(chan error, 1)
		httpDone := make(chan *httptest.ResponseRecorder, 1)
		go func() { _, err := f.owner.Admit(t.Context(), ownerID, sealed, f.f.n.f.now); ownerDone <- err }()
		go func() { reply := httptest.NewRecorder(); f.f.api.ServeHTTP(reply, r); httpDone <- reply }()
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
				t.Fatal("both callers did not reach device cap lock")
			}
			time.Sleep(time.Millisecond)
		}
		if err = holder.Commit(); err != nil {
			t.Fatal(err)
		}
		ownerErr, reply := <-ownerDone, <-httpDone
		if !(ownerErr == nil && reply.Code == http.StatusConflict || errors.Is(ownerErr, enrollment.ErrConflict) && reply.Code == http.StatusOK) {
			t.Fatal("both ingress paths escaped one slot", ownerErr, reply.Code)
		}
		var count int
		if err = fixtureOwner.QueryRow(`SELECT count(*) FROM managed_support_archive_commands WHERE device=$1`, f.request.TargetDevice).Scan(&count); err != nil || count != 1 {
			t.Fatal("concurrent cap cardinality", count, err)
		}
	})
}

func TestSupportArchiveControlAuditAndCallerRollbackAreAtomic(t *testing.T) {
	t.Run("caller-rollback", func(t *testing.T) {
		f := newArchiveControlFixture(t)
		scope, sealed := f.input(t)
		tx, err := fixtureControl.BeginTx(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		view, err := f.backend.Request(t.Context(), tx, scope, sealed)
		if err != nil || view.untilMs <= scope.ObservedAtMs {
			t.Fatal("staged restricted admission", err)
		}
		if err = f.backend.Revalidate(t.Context(), tx, scope, f.f.api.Clock()); err != nil {
			t.Fatal(err)
		}
		f.counts(t, 0, 0, 0)
		if err = tx.Rollback(); err != nil {
			t.Fatal(err)
		}
		f.counts(t, 0, 0, 0)
	})
	for _, mode := range []string{"drop", "rewrite", "deferred"} {
		t.Run(mode, func(t *testing.T) {
			f := newArchiveControlFixture(t)
			body := `IF NEW.action='support.archive.request' THEN RETURN NULL; END IF; RETURN NEW;`
			if mode == "rewrite" {
				body = `IF NEW.action='support.archive.request' THEN NEW.after_hash=''; END IF; RETURN NEW;`
			}
			if mode == "deferred" {
				body = `IF NEW.action='support.archive.request' THEN RAISE EXCEPTION 'synthetic archive Control commit failure'; END IF; RETURN NEW;`
			}
			if _, err := fixtureOwner.Exec(`CREATE FUNCTION archive_control_fixture_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN ` + body + ` END $$`); err != nil {
				t.Fatal(err)
			}
			trigger := `CREATE TRIGGER archive_control_fixture_audit BEFORE INSERT ON catalog_audit FOR EACH ROW EXECUTE FUNCTION archive_control_fixture_audit()`
			if mode == "deferred" {
				trigger = `CREATE CONSTRAINT TRIGGER archive_control_fixture_audit AFTER INSERT ON catalog_audit DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION archive_control_fixture_audit()`
			}
			if _, err := fixtureOwner.Exec(trigger); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if _, err := fixtureOwner.Exec(`DROP TRIGGER IF EXISTS archive_control_fixture_audit ON catalog_audit; DROP FUNCTION IF EXISTS archive_control_fixture_audit()`); err != nil {
					t.Error(err)
				}
			})
			if reply := f.call(t, f.operation(), f.request); reply.Code != http.StatusServiceUnavailable {
				t.Fatal("audit failure did not roll back opaquely", reply.Code)
			}
			f.counts(t, 0, 0, 0)
		})
	}
}

func TestSupportArchiveControlFencesEpochBeforeAndAfterCommit(t *testing.T) {
	t.Run("same-transaction-final-head", func(t *testing.T) {
		f := newArchiveControlFixture(t)
		scope, sealed := f.input(t)
		tx, err := fixtureControl.BeginTx(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		if _, err = f.backend.Request(t.Context(), tx, scope, sealed); err != nil {
			t.Fatal(err)
		}
		f.f.head.Add(1)
		if err = f.backend.Revalidate(t.Context(), tx, scope, f.f.api.Clock()); !errors.Is(err, enrollment.ErrDenied) {
			t.Fatal("rotated final head accepted", err)
		}
		if err = tx.Rollback(); err != nil {
			t.Fatal(err)
		}
		f.counts(t, 0, 0, 0)
	})
	for _, mode := range []string{"rotated", "unavailable-once"} {
		t.Run(mode, func(t *testing.T) {
			f := newArchiveControlFixture(t)
			var failed atomic.Bool
			epoch := f.f.head.Load()
			head := func(ctx context.Context) (int64, error) {
				var exists bool
				err := fixtureOwner.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM managed_support_archive_commands WHERE id=$1)`, f.id).Scan(&exists)
				if err != nil {
					return 0, err
				}
				if exists {
					if mode == "rotated" {
						return epoch + 1, nil
					}
					if failed.CompareAndSwap(false, true) {
						return 0, errors.New("synthetic postcommit head unavailable")
					}
				}
				return epoch, nil
			}
			backend, err := NewSupportArchiveOperator(f.f.control.Store, supportstatusauthority.EpochHead(head))
			if err != nil {
				t.Fatal(err)
			}
			f.f.control.SupportArchive = backend
			reply := f.call(t, f.operation(), f.request)
			if reply.Code != http.StatusServiceUnavailable || bytes.Contains(reply.Body.Bytes(), []byte(f.id)) {
				t.Fatal("late commit metadata exposed", reply.Code)
			}
			f.counts(t, 1, 1, 1)
			if mode == "unavailable-once" {
				archiveControlView(t, f.call(t, f.operation(), f.request))
				f.counts(t, 1, 1, 2)
			}
		})
	}
}

func TestSupportArchiveControlPrivateCutoffWithholdsLateCommit(t *testing.T) {
	f := newArchiveControlFixture(t)
	until := f.f.n.f.now.Add(65 * time.Second).Truncate(time.Second)
	// Set the original grant before admission; its incarnation remains unchanged
	// when the remaining authority becomes short on an exact request retry.
	if _, err := fixtureOwner.Exec(`UPDATE catalog_acl SET expires=$3 WHERE actor=$1 AND action='support.archive.request' AND target_id=$2`,
		f.f.n.actor.ID, f.request.TargetDevice, until.Unix()); err != nil {
		t.Fatal(err)
	}
	first := archiveControlView(t, f.call(t, f.operation(), f.request))
	if _, err := fixtureOwner.Exec(`CREATE FUNCTION archive_control_fixture_commit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
	 IF NEW.action='support.archive.request' THEN PERFORM pg_advisory_xact_lock(4510910); END IF; RETURN NEW; END $$;
	 CREATE CONSTRAINT TRIGGER archive_control_fixture_commit AFTER INSERT ON catalog_audit DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION archive_control_fixture_commit()`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := fixtureOwner.Exec(`DROP TRIGGER IF EXISTS archive_control_fixture_commit ON catalog_audit; DROP FUNCTION IF EXISTS archive_control_fixture_commit()`); err != nil {
			t.Error(err)
		}
	})
	f.f.n.f.now = until.Add(-1500 * time.Millisecond)
	f.f.api.Clock = func() time.Time { return f.f.n.f.now }
	r, _ := f.httpRequest(t, f.operation(), f.request)
	holder, err := fixtureOwner.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Rollback()
	if _, err = holder.Exec(`SELECT pg_advisory_xact_lock(4510910)`); err != nil {
		t.Fatal(err)
	}
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { reply := httptest.NewRecorder(); f.f.api.ServeHTTP(reply, r); done <- reply }()
	deadline := time.Now().Add(time.Second)
	for {
		var waiting bool
		if err = fixtureOwner.QueryRow(`SELECT EXISTS(SELECT 1 FROM pg_locks WHERE locktype='advisory' AND objid=4510910 AND NOT granted)`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("retry did not reach deferred commit")
		}
		time.Sleep(time.Millisecond)
	}
	<-time.NewTimer(1600 * time.Millisecond).C
	if err = holder.Commit(); err != nil {
		t.Fatal(err)
	}
	reply := <-done
	if reply.Code != http.StatusServiceUnavailable || bytes.Contains(reply.Body.Bytes(), []byte(first.CommandID)) {
		t.Fatal("earlier original ACL cutoff was lost at commit", reply.Code)
	}
	f.counts(t, 1, 1, 2)
	command, _, _, _, _, _, _ := f.stored(t)
	c, err := supportarchive.DecodeCommand(command)
	if err != nil || c.RequestedAtMs != first.RequestedAtMs || c.ExpiresAtMs != first.ExpiresAtMs {
		t.Fatal("late retry renewed command")
	}
}
