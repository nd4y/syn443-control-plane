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
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/nd4y/syn443-control-plane/internal/supportarchive"
)

type archiveDeviceReadFixture struct {
	*archivePolicyFixture
	api     *enrollment.API
	session enrollment.Session
	first   ArchiveOwnerPermit
	at      time.Time
}

func newArchiveDeviceReadFixture(t *testing.T) *archiveDeviceReadFixture {
	t.Helper()
	ownerArchiveFixture(t)
	f := newArchivePolicyFixture(t)
	for _, schema := range []string{SupportArchiveDeviceStorageSchema, SupportArchiveDeviceSchema, SupportArchiveDeviceRoles} {
		if _, err := fixtureOwner.Exec(schema); err != nil {
			t.Fatal("isolated restricted archive read migration", err)
		}
	}
	body, status := f.f.n.f.deviceCall(t, f.f.n.deviceStore, "/v1/invitations/complete", f.f.n.claim, identity.Hash([]byte("synthetic archive session")))
	var completion invitation.Completion
	if status != http.StatusOK || json.Unmarshal(body, &completion) != nil || completion.Session.DeviceID != f.request.TargetDevice {
		t.Fatal("actual archive fixture session", status)
	}
	api := f.f.n.f.invitationAPI(t, f.f.n.deviceStore)
	f.ready(t)
	first, err := f.issuer.Issue(t.Context(), f.id, f.f.n.f.now.Add(2*time.Second))
	if err != nil {
		t.Fatal("actual owner POLICY prerequisite", err)
	}
	return &archiveDeviceReadFixture{f, api, completion.Session, first, f.f.n.f.now.Add(3 * time.Second)}
}

type archiveDeviceReadRecord struct {
	command, approval, permit, wire, confirmation                                              []byte
	requestHash, approvalHash, permitHash, actor                                               string
	approved, approvalUntil, issued, permitUntil, incarnation, operatorUntil, until, retention int64
}

func (r *archiveDeviceReadRecord) scan(row *sql.Row) error {
	return row.Scan(&r.command, &r.requestHash, &r.approval, &r.approvalHash, &r.approved, &r.approvalUntil, &r.permit, &r.permitHash,
		&r.issued, &r.permitUntil, &r.actor, &r.incarnation, &r.operatorUntil, &r.until, &r.wire, &r.confirmation, &r.retention)
}

func (f *archiveDeviceReadFixture) args(t *testing.T, at time.Time) []any {
	t.Helper()
	b, err := f.api.Store.Lookup(t.Context(), f.session.AccessToken, false)
	if err != nil {
		t.Fatal(err)
	}
	return []any{b.Device, b.Jkt, f.f.n.target.GrantHash, b.Session, f.id, f.f.head.Load(), at.UnixMilli(), int64(time.Hour / time.Millisecond)}
}

func (f *archiveDeviceReadFixture) read(t *testing.T, offer, fail bool) (archiveDeviceReadRecord, error) {
	t.Helper()
	var r archiveDeviceReadRecord
	path := f.api.Origin + "/v1/device/support-archive/offer"
	raw := []byte("{}")
	binding, err := f.api.Store.Lookup(t.Context(), f.session.AccessToken, false)
	if err != nil {
		t.Fatal(err)
	}
	signedProof := signed(t, f.f.n.f.phone, path, f.session.AccessToken, binding.Nonce, raw, f.at)
	proof, err := identity.VerifyProof(signedProof, identity.ProofContext{
		Method: "POST", URI: path, Token: f.session.AccessToken, Nonce: binding.Nonce, BodyHash: identity.Hash(raw), Now: f.at,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.api.Store.WithDeviceSession(t.Context(), binding, f.session.AccessToken, proof, f.at, func(ctx context.Context, tx *sql.Tx, a enrollment.DeviceAuthority) (enrollment.DeviceResult, error) {
		args := []any{a.Binding.Device, a.Binding.Jkt, a.GrantHash, a.Binding.Session, f.id, f.f.head.Load(), f.at.UnixMilli(), int64(time.Hour / time.Millisecond)}
		query := `SELECT * FROM managed_support_archive_device_load($1,$2,$3,$4,$5,$6,$7,$8)`
		if offer {
			query = `SELECT * FROM managed_support_archive_device_offer($1,$2,$3,$4,$5,$6,$7)`
			args = append(args[:4], args[5:]...)
		}
		if e := r.scan(tx.QueryRowContext(ctx, query, args...)); e != nil {
			if offer && errors.Is(e, sql.ErrNoRows) {
				return enrollment.DeviceResult{UntilMs: min(a.AccountUntilMs, a.Binding.AccessUntil*1000, a.Binding.RefreshUntil*1000)}, nil
			}
			return enrollment.DeviceResult{}, e
		}
		command, e := supportarchive.DecodeCommand(r.command)
		if e != nil {
			return enrollment.DeviceResult{}, e
		}
		live := supportarchive.LiveBinding{TargetDevice: a.Binding.Device, KeyThumbprint: a.Binding.Jkt, AuthorizationBinding: identity.Hash([]byte(a.Binding.Jkt + "\x00" + a.GrantHash)),
			SecurityEpoch: f.f.head.Load(), RevocationFloor: command.RevocationFloor, UntilMs: r.operatorUntil}
		operator := supportarchive.OperatorBinding{RequesterHash: r.actor, GrantIncarnation: r.incarnation, UntilMs: r.operatorUntil}
		roots := f.issuer.policyRoots
		if fail {
			roots = nil
		}
		verified, e := policy.VerifySupportArchivePermit(string(r.permit), string(r.approval), command, live, operator, f.issuer.configRoots, roots, f.at)
		if e != nil || verified.PermitHash != r.permitHash || verified.ApprovalHash != r.approvalHash {
			return enrollment.DeviceResult{}, enrollment.ErrDenied
		}
		return enrollment.DeviceResult{Value: true, UntilMs: r.until}, nil
	})
	return r, err
}

func (f *archiveDeviceReadFixture) offers(t *testing.T, want int) {
	t.Helper()
	var n int
	if err := fixtureOwner.QueryRow(`SELECT count(*) FROM catalog_audit WHERE action='support.archive.offer' AND request_id=$1`, f.id).Scan(&n); err != nil || n != want {
		t.Fatal("unexpected committed archive offer audit", n, err)
	}
}

func TestSupportArchiveDeviceReadJoinsOwnerChainWithCurrentSession(t *testing.T) {
	f := newArchiveDeviceReadFixture(t)
	r, err := f.read(t, true, false)
	if err != nil || string(r.permit) != f.first.Compact || !bytes.Equal(r.approval, f.compact(t)) || r.actor != f.f.n.actor.ID ||
		r.until <= f.at.UnixMilli() || r.retention < f.first.Command.ExpiresAtMs || len(r.wire) != 0 {
		t.Fatal("restricted first chain projection", err)
	}
	f.offers(t, 1)
	loaded, err := f.read(t, false, false)
	if err != nil || !bytes.Equal(r.command, loaded.command) || !bytes.Equal(r.permit, loaded.permit) || loaded.issued != r.issued || loaded.permitUntil != r.permitUntil {
		t.Fatal("locked load changed first permit", err)
	}
	f.offers(t, 1)
	// A short access session is a response cutoff, not a shorter original
	// CONFIG approval horizon. The immutable signatures remain valid.
	args := f.args(t, f.at)
	if _, err = fixtureOwner.Exec(`UPDATE identity_sessions SET access_until=$2 WHERE id=$1`, args[3], f.at.Add(10*time.Second).Unix()); err != nil {
		t.Fatal(err)
	}
	r, err = f.read(t, false, false)
	if err != nil || r.until >= r.operatorUntil || r.permitUntil > r.operatorUntil {
		t.Fatal("session cutoff replaced original signer authority", err)
	}
}

func TestSupportArchiveDeviceReadRejectsStaleAndForeignAuthority(t *testing.T) {
	for _, kind := range []string{"device", "key", "grant", "session", "epoch", "deadline", "retention", "revoked", "regranted", "floor"} {
		t.Run(kind, func(t *testing.T) {
			f := newArchiveDeviceReadFixture(t)
			args := f.args(t, f.at)
			switch kind {
			case "device":
				args[0] = "synthetic-other-device"
			case "key":
				args[1] = identity.Hash([]byte("synthetic other key"))
			case "grant":
				args[2] = identity.Hash([]byte("synthetic other grant"))
			case "session":
				args[3] = "synthetic-other-session"
			case "epoch":
				args[5] = f.f.head.Load() + 1
			case "deadline":
				args[6] = f.at.Add(4 * time.Minute).UnixMilli()
			case "retention":
				args[7] = int64(899999)
			case "revoked", "regranted":
				if _, err := fixtureOwner.Exec(`DELETE FROM catalog_acl WHERE actor=$1 AND action='support.archive.request' AND target_id=$2`, f.f.n.actor.ID, f.request.TargetDevice); err != nil {
					t.Fatal(err)
				}
				if kind == "regranted" {
					f.f.grant(t, supportarchive.RequestGrant, f.request.TargetDevice, f.at.Add(time.Hour))
				}
			case "floor":
				if _, err := fixtureOwner.Exec(`UPDATE managed_support_status_device_floors SET floor=$2 WHERE device=$1`, f.request.TargetDevice, f.first.Command.RevocationFloor+1); err != nil {
					t.Fatal(err)
				}
			}
			var r archiveDeviceReadRecord
			if err := r.scan(fixtureDevice.QueryRow(`SELECT * FROM managed_support_archive_device_load($1,$2,$3,$4,$5,$6,$7,$8)`, args...)); err == nil {
				t.Fatal("stale or foreign SQL scope accepted")
			}
			f.offers(t, 0)
		})
	}
}

func (f *archiveDeviceReadFixture) custody(t *testing.T) (archiveOwnerFixtureReceipt, []byte, []byte) {
	t.Helper()
	r := newArchiveOwnerReceipt(t, "joined archive wire custody", f.at.Add(time.Hour))
	r.command = f.id
	r.id = identity.Hash([]byte("syn443/support-archive/receipt/v1\x00" + f.id))
	r.device = f.request.TargetDevice
	r.key = f.first.Command.KeyThumbprint
	r.accepted = f.at
	requestHash, err := supportarchive.CommandHash(f.first.Command)
	if err != nil {
		t.Fatal(err)
	}
	confirmation, err := archiveCanonical(supportarchive.DeviceConfirmation{SchemaVersion: 1, Action: supportarchive.UploadAction, CommandID: f.id, RequestHash: requestHash,
		PermitHash: identity.Hash([]byte(f.first.Compact)), Decision: "approved", ZIPSHA256: r.zipHash, ManifestSHA256: r.manifestHash, ArchiveBytes: r.archiveBytes})
	if err != nil {
		t.Fatal(err)
	}
	wire, err := supportarchive.EncodeUploadReceipt(supportarchive.UploadReceipt{SchemaVersion: 1, Action: supportarchive.UploadAction, CommandID: f.id, RequestHash: requestHash, State: supportarchive.UploadStored,
		UploadHash: identity.Hash([]byte("synthetic whole upload frame digest")), AcceptedAtMs: f.at.UnixMilli()})
	if err != nil {
		t.Fatal(err)
	}
	return r, confirmation, wire
}

func (f *archiveDeviceReadFixture) addSidecar(t *testing.T, r archiveOwnerFixtureReceipt, confirmation, wire []byte) error {
	t.Helper()
	requestHash, err := supportarchive.CommandHash(f.first.Command)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := fixtureOwner.BeginTx(t.Context(), nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	_, err = tx.Exec(`INSERT INTO managed_support_archive_upload_receipts VALUES($1,$2,$3,$4,$5,$6)`, r.id, requestHash,
		identity.Hash([]byte(f.first.Compact)), identity.Hash([]byte("synthetic whole upload frame digest")), confirmation, wire)
	if err != nil {
		return err
	}
	// Synthetic owner custody needs matching immutable lineage too. This does
	// not stand in for the separate real HTTP/AEAD acceptance fixture.
	_, err = tx.Exec(`INSERT INTO catalog_audit(actor,action,target,request_id,observed_at,before_hash,after_hash,outcome)
	 VALUES($1,'support.archive.upload.accept',$2,$3,$4,$5,$6,'allowed')`, r.device, r.id, r.command, r.accepted.Unix(),
		identity.Hash([]byte(f.first.Compact)), identity.Hash([]byte("synthetic whole upload frame digest")))
	if err != nil {
		return err
	}
	return tx.Commit()
}

func TestSupportArchiveDeviceReadPreservesLegacyAndFirstWire(t *testing.T) {
	f := newArchiveDeviceReadFixture(t)
	r, confirmation, wire := f.custody(t)
	if err := writeArchiveOwnerFixture(t, r, true); err != nil {
		t.Fatal(err)
	}
	if _, err := fixtureOwner.Exec(SupportArchiveDeviceStorageSchema); err != nil {
		t.Fatal("repeat additive owner upgrade", err)
	}
	var count int
	var before []byte
	if err := fixtureOwner.QueryRow(`SELECT (SELECT count(*) FROM managed_support_archive_upload_receipts WHERE archive_id=$1),ciphertext FROM managed_support_archive_ciphertexts WHERE archive_id=$1`, r.id).Scan(&count, &before); err != nil || count != 0 || !bytes.Equal(before, r.sealed) {
		t.Fatal("migration adopted or changed legacy custody", err)
	}
	if _, err := f.read(t, false, false); err == nil {
		t.Fatal("legacy receipt invented a first wire reply")
	}
	if offer, err := f.read(t, true, false); err != nil || len(offer.command) != 0 {
		t.Fatal("settled legacy custody was offered", err)
	}
	// Owner-only storage fixture supplies exact closed metadata here. This is
	// not a runtime upload, AEAD acceptance or the future store wrapper test.
	if err := f.addSidecar(t, r, confirmation, wire); err != nil {
		t.Fatal("closed sidecar prerequisite", err)
	}
	loaded, err := f.read(t, false, false)
	if err != nil || !bytes.Equal(loaded.wire, wire) || !bytes.Equal(loaded.confirmation, confirmation) || loaded.retention != r.expires.UnixMilli() {
		t.Fatal("first wire or retention replaced", err)
	}
	for _, query := range []string{`UPDATE managed_support_archive_upload_receipts SET wire_receipt=wire_receipt WHERE archive_id=$1`, `DELETE FROM managed_support_archive_upload_receipts WHERE archive_id=$1`} {
		if _, err = fixtureOwner.Exec(query, r.id); err == nil {
			t.Fatal("wire sidecar mutable")
		}
	}
	if _, err = fixtureOwner.Exec(`CREATE OR REPLACE FUNCTION archive_read_fixture_purge() RETURNS trigger LANGUAGE plpgsql AS $$
 BEGIN IF NEW.action='support.archive.purge' THEN RETURN NULL; END IF; RETURN NEW; END $$;
 CREATE TRIGGER archive_read_fixture_purge BEFORE INSERT ON catalog_audit FOR EACH ROW EXECUTE FUNCTION archive_read_fixture_purge()`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := fixtureOwner.Exec(`DROP TRIGGER IF EXISTS archive_read_fixture_purge ON catalog_audit; DROP FUNCTION IF EXISTS archive_read_fixture_purge()`); err != nil {
			t.Error(err)
		}
	})
	if n, e := supportarchive.PurgeExpired(t.Context(), fixtureOwner, r.expires.Truncate(time.Millisecond), 1); n != 0 || !errors.Is(e, supportarchive.ErrStorageUnavailable) {
		t.Fatal("failed purge audit removed wire custody", n, e)
	}
	if err = fixtureOwner.QueryRow(`SELECT count(*) FROM managed_support_archive_upload_receipts WHERE archive_id=$1`, r.id).Scan(&count); err != nil || count != 1 {
		t.Fatal("purge rollback lost sidecar", err)
	}
	if _, err = fixtureOwner.Exec(`DROP TRIGGER archive_read_fixture_purge ON catalog_audit`); err != nil {
		t.Fatal(err)
	}
	if n, err := supportarchive.PurgeExpired(t.Context(), fixtureOwner, r.expires.Truncate(time.Millisecond), 1); err != nil || n != 1 {
		t.Fatal("existing audited retention did not cascade sidecar", n, err)
	}
	if err := fixtureOwner.QueryRow(`SELECT count(*) FROM managed_support_archive_upload_receipts WHERE archive_id=$1`, r.id).Scan(&count); err != nil || count != 0 {
		t.Fatal("wire sidecar survived archive purge", err)
	}
}

func TestSupportArchiveDeviceReadRequiresCanonicalBoundSidecar(t *testing.T) {
	for _, kind := range []string{"confirmation-space", "receipt-space", "receipt-time", "short-retention"} {
		t.Run(kind, func(t *testing.T) {
			f := newArchiveDeviceReadFixture(t)
			r, confirmation, wire := f.custody(t)
			switch kind {
			case "confirmation-space":
				confirmation = append([]byte(" "), confirmation...)
			case "receipt-space":
				wire = append(wire, '\n')
			case "receipt-time":
				value, err := supportarchive.DecodeUploadReceipt(wire)
				if err != nil {
					t.Fatal(err)
				}
				value.AcceptedAtMs++
				wire, err = supportarchive.EncodeUploadReceipt(value)
				if err != nil {
					t.Fatal(err)
				}
			case "short-retention":
				r.expires = time.UnixMilli(f.first.Command.ExpiresAtMs - 1)
			}
			if err := writeArchiveOwnerFixture(t, r, true); err != nil {
				t.Fatal(err)
			}
			if err := f.addSidecar(t, r, confirmation, wire); err == nil {
				t.Fatal("noncanonical or short-retained wire sidecar accepted")
			}
			var count int
			if err := fixtureOwner.QueryRow(`SELECT count(*) FROM managed_support_archive_upload_receipts WHERE archive_id=$1`, r.id).Scan(&count); err != nil || count != 0 {
				t.Fatal("failed sidecar persisted", err)
			}
		})
	}
}

func TestSupportArchiveDeviceReadAuditsAtomically(t *testing.T) {
	t.Run("caller-verification-fails", func(t *testing.T) {
		f := newArchiveDeviceReadFixture(t)
		if _, err := f.read(t, true, true); err == nil {
			t.Fatal("failed verification committed")
		}
		f.offers(t, 0)
	})
	for _, mode := range []string{"drop", "rewrite", "deferred"} {
		t.Run(mode, func(t *testing.T) {
			f := newArchiveDeviceReadFixture(t)
			body := `IF NEW.action='support.archive.offer' THEN RAISE EXCEPTION 'synthetic archive offer audit rejection'; END IF; RETURN NEW;`
			if mode == "drop" {
				body = `IF NEW.action='support.archive.offer' THEN RETURN NULL; END IF; RETURN NEW;`
			}
			if mode == "rewrite" {
				body = `IF NEW.action='support.archive.offer' THEN NEW.before_hash=''; END IF; RETURN NEW;`
			}
			if _, err := fixtureOwner.Exec(`CREATE OR REPLACE FUNCTION archive_read_fixture_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN ` + body + ` END $$`); err != nil {
				t.Fatal(err)
			}
			trigger := `CREATE TRIGGER archive_read_fixture_audit BEFORE INSERT ON catalog_audit FOR EACH ROW EXECUTE FUNCTION archive_read_fixture_audit()`
			if mode == "deferred" {
				trigger = `CREATE CONSTRAINT TRIGGER archive_read_fixture_audit AFTER INSERT ON catalog_audit DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION archive_read_fixture_audit()`
			}
			if _, err := fixtureOwner.Exec(trigger); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if _, err := fixtureOwner.Exec(`DROP TRIGGER IF EXISTS archive_read_fixture_audit ON catalog_audit; DROP FUNCTION IF EXISTS archive_read_fixture_audit()`); err != nil {
					t.Error(err)
				}
			})
			if _, err := f.read(t, true, false); err == nil {
				t.Fatal("missing exact offer audit committed")
			}
			f.offers(t, 0)
		})
	}
}

func TestSupportArchiveDeviceReadFencesWaitsAndCurrentDeadline(t *testing.T) {
	for _, kind := range []string{"command", "receipt"} {
		t.Run(kind, func(t *testing.T) {
			f := newArchiveDeviceReadFixture(t)
			args := f.args(t, f.at)
			var permitUntil int64
			if err := fixtureOwner.QueryRow(`SELECT expires_at_ms FROM managed_support_archive_permits WHERE command_id=$1`, f.id).Scan(&permitUntil); err != nil {
				t.Fatal(err)
			}
			args[6] = permitUntil - 1500
			archiveID := ""
			if kind == "receipt" {
				r, confirmation, wire := f.custody(t)
				if err := writeArchiveOwnerFixture(t, r, true); err != nil {
					t.Fatal(err)
				}
				if err := f.addSidecar(t, r, confirmation, wire); err != nil {
					t.Fatal(err)
				}
				archiveID = r.id
			}
			holder, err := fixtureOwner.BeginTx(t.Context(), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer holder.Rollback()
			lockQuery, lockValue, lockType := `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "support-archive/"+f.id, "advisory"
			if kind == "receipt" {
				lockQuery, lockValue, lockType = `SELECT archive_id FROM managed_support_archive_receipts WHERE archive_id=$1 FOR UPDATE`, archiveID, "transactionid"
			}
			if _, err = holder.Exec(lockQuery, lockValue); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() {
				var r archiveDeviceReadRecord
				done <- r.scan(fixtureDevice.QueryRow(`SELECT * FROM managed_support_archive_device_load($1,$2,$3,$4,$5,$6,$7,$8)`, args...))
			}()
			deadline := time.Now().Add(time.Second)
			for {
				var waiting int
				if err = fixtureOwner.QueryRow(`SELECT count(*) FROM pg_locks WHERE locktype=$1 AND NOT granted`, lockType).Scan(&waiting); err != nil {
					t.Fatal(err)
				}
				if waiting > 0 {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("archive read did not reach held lock", kind)
				}
				time.Sleep(time.Millisecond)
			}
			// The SQL function has already started when its real waiter is visible.
			// Count the hold from this checkpoint, not goroutine scheduling time.
			timer := time.NewTimer(1600 * time.Millisecond)
			<-timer.C
			if err = holder.Commit(); err != nil {
				t.Fatal(err)
			}
			if err = <-done; err == nil {
				t.Fatal("lock wait extended first permit")
			}
			f.offers(t, 0)
		})
	}
}

func TestSupportArchiveDeviceReadRestrictsRoleAndLeavesBackendDisabled(t *testing.T) {
	f := newArchiveDeviceReadFixture(t)
	args := f.args(t, f.at)
	for _, db := range []*sql.DB{fixtureOwner, fixtureControl, fixtureSigner, fixtureSourceWorker} {
		var r archiveDeviceReadRecord
		if err := r.scan(db.QueryRow(`SELECT * FROM managed_support_archive_device_load($1,$2,$3,$4,$5,$6,$7,$8)`, args...)); err == nil {
			t.Fatal("foreign role projected archive authority")
		}
	}
	for _, query := range []string{`SELECT * FROM managed_support_archive_upload_receipts`, `INSERT INTO managed_support_archive_upload_receipts SELECT * FROM managed_support_archive_upload_receipts`,
		`SELECT * FROM managed_support_archive_admission_proofs`, `SELECT * FROM managed_support_archive_permits`} {
		if _, err := fixtureDevice.Exec(query); err == nil {
			t.Fatal("runtime raw archive access allowed")
		}
	}
	var r archiveDeviceReadRecord
	if err := r.scan(fixtureDevice.QueryRow(`SELECT * FROM managed_support_archive_device_lock($1,$2,$3,$4,$5,$6,$7,$8)`, args...)); err == nil {
		t.Fatal("private lock helper exposed")
	}
	reply := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/v1/device/support-archive/offer", bytes.NewReader([]byte("{}")))
	f.api.ServeHTTP(reply, request)
	if reply.Code != http.StatusNotFound {
		t.Fatal("read prerequisite activated archive backend", reply.Code)
	}
	f.offers(t, 0)
}
