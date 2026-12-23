//go:build postgres

package deviceprovisioning

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/supportarchive"
)

type archiveGetFixture struct {
	*archiveControlFixture
}

func newArchiveGetFixture(t *testing.T) archiveGetFixture {
	t.Helper()
	ownerArchiveFixture(t)
	f := newArchiveControlFixture(t)
	for _, schema := range []string{SupportArchiveDeviceStorageSchema, ArchiveGetSchema} {
		if _, err := fixtureOwner.Exec(schema); err != nil {
			t.Fatal("explicit archive status prerequisite", err)
		}
	}
	view := archiveControlView(t, f.call(t, f.operation(), f.request))
	f.f.n.f.now = time.UnixMilli(view.RequestedAtMs).Add(time.Second)
	f.f.api.Clock = func() time.Time { return f.f.n.f.now }
	return archiveGetFixture{f}
}

func (f archiveGetFixture) allow(t *testing.T) {
	t.Helper()
	f.f.grant(t, supportarchive.GetGrant, f.request.TargetDevice, f.f.api.Clock().Add(time.Hour))
}

func (f archiveGetFixture) readID(label string) string {
	return identity.Hash([]byte("synthetic archive status " + label))
}

func (f archiveGetFixture) address() supportarchive.GetRequest {
	return supportarchive.GetRequest{TargetDevice: f.request.TargetDevice, CommandID: f.id}
}

func (f archiveGetFixture) requestState(t *testing.T, id string, payload any, proof string) (*httptest.ResponseRecorder, string) {
	t.Helper()
	raw, err := archiveCanonical(map[string]any{"version": 1, "action": supportarchive.GetGrant, "requestId": id, "payload": payload})
	if err != nil {
		t.Fatal(err)
	}
	token := strings.Repeat("synthetic-control-token-", 2)
	uri := f.f.control.Origin + "/v1/control/action"
	if proof == "" {
		proof = signed(t, f.f.n.f.key, uri, token, "", raw, f.f.api.Clock())
	}
	r := httptest.NewRequest(http.MethodPost, uri, bytes.NewReader(raw))
	r.RemoteAddr = "127.0.0.1:49002"
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Authorization", "DPoP "+token)
	r.Header.Set("DPoP", proof)
	reply := httptest.NewRecorder()
	f.f.api.ServeHTTP(reply, r)
	return reply, proof
}

func (f archiveGetFixture) expect(t *testing.T, label, want string) string {
	t.Helper()
	request := f.readID(label)
	reply, proof := f.requestState(t, request, f.address(), "")
	expected, err := archiveCanonical(map[string]string{"commandId": f.id, "state": want, "targetDevice": f.request.TargetDevice})
	if err != nil || reply.Code != http.StatusOK || reply.Header().Get("Cache-Control") != "no-store" ||
		!bytes.Equal(bytes.TrimSpace(reply.Body.Bytes()), expected) {
		t.Fatal("expected only the three current status fields", label, reply.Code, err)
	}
	var count int
	err = fixtureOwner.QueryRow(`SELECT count(*) FROM catalog_audit WHERE actor=$1 AND action='support.archive.get'
		AND target=$2 AND request_id=$3 AND before_hash=$4 AND after_hash=$5 AND outcome='allowed'`,
		f.f.n.actor.ID, f.request.TargetDevice, request, f.id, identity.Hash(expected)).Scan(&count)
	if err != nil || count != 1 {
		t.Fatal("missing exact status audit", label, count, err)
	}
	return proof
}

func (f archiveGetFixture) reject(t *testing.T, request string, payload any, proof string, status int) {
	t.Helper()
	reply, _ := f.requestState(t, request, payload, proof)
	var fields map[string]string
	if reply.Code != status || json.Unmarshal(reply.Body.Bytes(), &fields) != nil || len(fields) != 1 || fields["code"] == "" {
		t.Fatal("unexpected archive denial or exposed status", reply.Code)
	}
}

func (f archiveGetFixture) checkAudits(t *testing.T, want int) {
	t.Helper()
	var count int
	if err := fixtureOwner.QueryRow(`SELECT count(*) FROM catalog_audit WHERE action='support.archive.get'`).Scan(&count); err != nil || count != want {
		t.Fatal("unexpected read audit count", count, err)
	}
}

func TestSupportArchiveGetReadsOnlyCurrentRequestWithFreshProof(t *testing.T) {
	f := newArchiveGetFixture(t)
	// Reapplying the opt-in owner definition cannot grant any user the action.
	if _, err := fixtureOwner.Exec(ArchiveGetSchema); err != nil {
		t.Fatal(err)
	}
	denied, oldProof := f.requestState(t, f.readID("no-exact-grant"), f.address(), "")
	if denied.Code != http.StatusForbidden {
		t.Fatal("wildcard or request grant permitted reading status", denied.Code)
	}
	f.allow(t)
	// This operation never reached a successful SQL audit. Only the catalog
	// proof-consumption check can stop the same signed request after the grant.
	f.reject(t, f.readID("no-exact-grant"), f.address(), oldProof, http.StatusForbidden)
	f.f.control.SupportArchive = nil
	f.reject(t, f.readID("disabled"), f.address(), "", http.StatusForbidden)
	f.f.control.SupportArchive = f.backend
	f.reject(t, f.operation(), f.address(), "", http.StatusForbidden)
	command, input, proof, body, hash, accepted, until := f.stored(t)
	readProof := f.expect(t, "first", "pending")
	f.reject(t, f.readID("first"), f.address(), readProof, http.StatusForbidden)
	f.reject(t, f.readID("first"), f.address(), "", http.StatusForbidden)
	substitute := f.readID("substitute")
	wrong := f.address()
	wrong.CommandID = identity.Hash([]byte("synthetic alternate command"))
	signedBody, err := archiveCanonical(map[string]any{"version": 1, "action": supportarchive.GetGrant, "requestId": substitute, "payload": wrong})
	if err != nil {
		t.Fatal(err)
	}
	substitutedProof := signed(t, f.f.n.f.key, f.f.control.Origin+"/v1/control/action", strings.Repeat("synthetic-control-token-", 2), "", signedBody, f.f.api.Clock())
	f.reject(t, substitute, f.address(), substitutedProof, http.StatusForbidden)
	f.reject(t, f.readID("extra"), map[string]string{"targetDevice": f.request.TargetDevice, "commandId": f.id, "state": "stored"}, "", http.StatusBadRequest)
	f.f.n.f.v.p.AuthTime = f.f.n.f.now.Add(-time.Hour).Unix()
	f.reject(t, f.readID("stale-mfa"), f.address(), "", http.StatusForbidden)
	f.f.n.f.v.p.AuthTime = f.f.n.f.now.Unix()
	f.expect(t, "fresh", "pending")

	// The first authorization ends before the command. Fresh MFA cannot
	// resurrect a request that can no longer produce an upload.
	f.f.n.f.now = time.UnixMilli(until)
	f.f.n.f.v.p.AuthTime = f.f.n.f.now.Unix()
	f.f.n.f.v.p.Expires = f.f.n.f.now.Unix() + 300
	f.expect(t, "boundary", "expired")
	a, b, c, d, e, g, h := f.stored(t)
	if !bytes.Equal(a, command) || !bytes.Equal(b, input) || !bytes.Equal(c, proof) || d != body || e != hash || g != accepted || h != until {
		t.Fatal("state read rewrote request, proof or deadline")
	}
	f.checkAudits(t, 3)
	f.counts(t, 1, 1, 1)
	f.state(t, 1, 0, 0)
	var permits int
	if err := fixtureOwner.QueryRow(`SELECT count(*) FROM managed_support_archive_permits WHERE command_id=$1`, f.id).Scan(&permits); err != nil || permits != 0 {
		t.Fatal("status read issued an upload permit", permits, err)
	}
}

func TestSupportArchiveGetPreservesStoredStateAcrossCommandExpiry(t *testing.T) {
	// Restricted Control -> CONFIG -> POLICY -> device DPoP upload.
	d := newArchiveDownloadFixture(t)
	if _, err := fixtureOwner.Exec(ArchiveGetSchema); err != nil {
		t.Fatal(err)
	}
	f := archiveGetFixture{d.chain.archiveControlFixture}
	f.f.api.Clock = d.now
	first, sealed, binding, manifest := d.upload.stored(t)
	f.reject(t, f.readID("download-grant-only"), f.address(), "", http.StatusForbidden)
	f.allow(t)
	if _, err := fixtureOwner.Exec(`DELETE FROM catalog_acl WHERE action='support.archive.download'`); err != nil {
		t.Fatal(err)
	}
	f.expect(t, "accepted", "stored")
	d.clock.Store(d.upload.first.Command.ExpiresAtMs)
	d.refreshPrincipal()
	f.expect(t, "retained", "stored")
	d.clock.Store(binding.ExpiresAtMs)
	d.refreshPrincipal()
	f.expect(t, "retention-boundary", "expired")
	got, cipher, bound, index := d.upload.stored(t)
	if !bytes.Equal(first, got) || !bytes.Equal(sealed, cipher) || binding != bound || manifest != index || d.audits(t) != 0 {
		t.Fatal("status read accessed download path or rewrote immutable storage")
	}
	f.checkAudits(t, 3)
	d.upload.rows(t, 1)
}

func TestSupportArchiveGetAfterActualPurge(t *testing.T) {
	d := newArchiveDownloadFixture(t)
	if _, err := fixtureOwner.Exec(ArchiveGetSchema); err != nil {
		t.Fatal(err)
	}
	f := archiveGetFixture{d.chain.archiveControlFixture}
	f.f.api.Clock = d.now
	f.allow(t)
	wire, sealed, binding, _ := d.upload.stored(t)
	receipt, err := supportarchive.DecodeUploadReceipt(wire)
	if err != nil || receipt.CommandID != f.id || receipt.UploadHash != identity.Hash(d.frame) ||
		binding.ExpiresAtMs <= d.upload.first.Command.ExpiresAtMs {
		t.Fatal("expected an accepted upload with an independent retention window")
	}
	archiveID := identity.Hash([]byte("syn443/support-archive/receipt/v1\x00" + f.id))
	var acceptanceID int64
	err = fixtureOwner.QueryRowContext(t.Context(), `SELECT id FROM catalog_audit
 WHERE action='support.archive.upload.accept' AND target=$1 AND request_id=$2 AND actor=$3
 AND observed_at=$4 AND before_hash=$5 AND after_hash=$6 AND outcome='allowed'`,
		archiveID, f.id, f.request.TargetDevice, receipt.AcceptedAtMs/1000,
		identity.Hash([]byte(d.upload.first.Compact)), receipt.UploadHash).Scan(&acceptanceID)
	if err != nil {
		t.Fatal("missing original upload audit", err)
	}

	// Read while retained. Only the owner cleanup has an exact, fixed cutoff.
	d.clock.Store(d.upload.first.Command.ExpiresAtMs)
	d.refreshPrincipal()
	f.expect(t, "before-purge", "stored")
	d.clock.Store(binding.ExpiresAtMs - 1)
	if n, err := supportarchive.PurgeExpired(t.Context(), fixtureOwner, d.now(), 1); err != nil || n != 0 {
		t.Fatal("purged before the retention deadline", n, err)
	}
	d.upload.rows(t, 1)
	d.clock.Store(binding.ExpiresAtMs)
	d.refreshPrincipal()
	for i, label := range []string{"after-purge", "after-repeated-purge"} {
		if n, err := supportarchive.PurgeExpired(t.Context(), fixtureOwner, d.now(), 1); err != nil || n != 1-i {
			t.Fatal("unexpected committed purge count", label, n, err)
		}
		f.expect(t, label, "expired")
		d.deny(t, label)
		var removed, accepted, purged bool
		err := fixtureOwner.QueryRowContext(t.Context(), `SELECT
 NOT EXISTS (SELECT 1 FROM managed_support_archive_receipts WHERE archive_id=$1 OR command_id=$2)
 AND NOT EXISTS (SELECT 1 FROM managed_support_archive_ciphertexts WHERE archive_id=$1)
 AND NOT EXISTS (SELECT 1 FROM managed_support_archive_upload_receipts WHERE archive_id=$1),
 (SELECT count(*)=1 AND bool_and(id=$3 AND request_id=$2 AND outcome='allowed')
  FROM catalog_audit WHERE action='support.archive.upload.accept' AND target=$1),
 (SELECT count(*)=1 AND bool_and(actor='' AND request_id=$2 AND observed_at=$4
  AND before_hash=$5 AND after_hash='' AND outcome='allowed')
  FROM catalog_audit WHERE action='support.archive.purge' AND target=$1)`,
			archiveID, f.id, acceptanceID, binding.ExpiresAtMs/1000, archiveDeviceStoreHash(sealed)).
			Scan(&removed, &accepted, &purged)
		if err != nil || !removed || !accepted || !purged || d.audits(t) != 0 {
			t.Fatal("purge left stored data or changed the audit lineage", label, err)
		}
	}
	f.checkAudits(t, 3)
}

func TestSupportArchiveGetRejectsForeignOrReplacedAuthority(t *testing.T) {
	f := newArchiveGetFixture(t)
	const read = "public.managed_support_archive_control_get(text,text,text,text,text,bigint,bigint,bigint,bigint)"
	for _, db := range []*sql.DB{fixtureControl, fixtureDevice, fixtureSigner, fixtureSourceWorker} {
		var ok bool
		if err := db.QueryRow(`SELECT has_function_privilege(current_user, $1, 'EXECUTE')`, read).Scan(&ok); err != nil || ok != (db == fixtureControl) {
			t.Fatal("status function visible to wrong runtime role", err)
		}
	}
	for _, q := range []string{`SELECT * FROM managed_support_archive_commands`, `SELECT * FROM managed_support_archive_ciphertexts`, `SELECT * FROM managed_support_archive_upload_receipts`} {
		if _, err := fixtureControl.Exec(q); err == nil {
			t.Fatal("status migration allowed direct table reads")
		}
	}
	address := f.address()
	f.f.grant(t, supportarchive.GetGrant, "device-foreign", f.f.api.Clock().Add(time.Hour))
	f.reject(t, f.readID("foreign-grant"), address, "", http.StatusForbidden)
	f.allow(t)
	f.expect(t, "current", "pending")
	wrong := address
	wrong.CommandID = identity.Hash([]byte("synthetic other command"))
	f.reject(t, f.readID("wrong-id"), wrong, "", http.StatusForbidden)
	wrong = address
	wrong.TargetDevice = "device-foreign"
	f.reject(t, f.readID("wrong-device"), wrong, "", http.StatusForbidden)

	// Another operator with both live ACLs still does not own this command.
	v := f.f.n.f.v
	subject := v.p.Subject
	v.p.Subject = "synthetic-other-admin"
	other := identity.Hash([]byte(v.p.Issuer + "\x00" + v.p.Subject))
	if _, err := fixtureOwner.Exec(`INSERT INTO catalog_acl(actor,action,target_kind,target_id,expires) VALUES
		($1,'support.archive.request','device',$2,$3),($1,'support.archive.get','device',$2,$3)`, other, address.TargetDevice, f.f.api.Clock().Unix()+3600); err != nil {
		t.Fatal(err)
	}
	f.reject(t, f.readID("other-actor"), address, "", http.StatusForbidden)
	v.p.Subject = subject
	f.expect(t, "owner", "pending")
	if _, err := fixtureOwner.Exec(`DELETE FROM catalog_acl WHERE actor=$1 AND action='support.archive.request' AND target_id=$2`, f.f.n.actor.ID, address.TargetDevice); err != nil {
		t.Fatal(err)
	}
	f.reject(t, f.readID("revoked"), address, "", http.StatusForbidden)
	f.f.grant(t, supportarchive.RequestGrant, address.TargetDevice, f.f.api.Clock().Add(time.Hour))
	f.reject(t, f.readID("replaced"), address, "", http.StatusForbidden)
	f.checkAudits(t, 2)

	for _, mode := range []string{"get-expired", "device-revoked", "floor", "epoch", "late-epoch", "post-commit-epoch"} {
		t.Run(mode, func(t *testing.T) {
			f := newArchiveGetFixture(t)
			f.allow(t)
			var err error
			status := http.StatusForbidden
			audits := 0
			switch mode {
			case "get-expired":
				_, err = fixtureOwner.Exec(`UPDATE catalog_acl SET expires=$2 WHERE action='support.archive.get' AND target_id=$1`, f.request.TargetDevice, f.f.api.Clock().Unix())
			case "device-revoked":
				_, err = fixtureOwner.Exec(`UPDATE identity_devices SET active=false WHERE id=$1`, f.request.TargetDevice)
			case "floor":
				_, err = fixtureOwner.Exec(`UPDATE managed_support_status_device_floors SET floor=floor+1 WHERE device=$1`, f.request.TargetDevice)
			case "epoch":
				f.f.head.Add(1)
			case "late-epoch", "post-commit-epoch":
				changeAt := 2
				if mode == "post-commit-epoch" {
					changeAt = 3
					audits = 1
				}
				checks := 0
				f.f.control.SupportArchive, err = NewSupportArchiveOperator(f.f.control.Store, func(context.Context) (int64, error) {
					checks++
					if checks == changeAt {
						f.f.head.Add(1)
					}
					return f.f.head.Load(), nil
				})
				status = http.StatusServiceUnavailable
			}
			if err != nil {
				t.Fatal(err)
			}
			f.reject(t, f.readID(mode), f.address(), "", status)
			f.checkAudits(t, audits)
		})
	}
}

func TestSupportArchiveGetWithholdsStateWithoutDurableAudit(t *testing.T) {
	for _, mode := range []string{"suppress", "rewrite", "commit"} {
		t.Run(mode, func(t *testing.T) {
			f := newArchiveGetFixture(t)
			f.allow(t)
			effect := `RETURN NULL;`
			trigger := `CREATE TRIGGER archive_get_fixture_audit BEFORE INSERT ON catalog_audit FOR EACH ROW EXECUTE FUNCTION archive_get_fixture_audit()`
			if mode == "rewrite" {
				effect = `NEW.after_hash='';`
			}
			if mode == "commit" {
				effect = `RAISE EXCEPTION 'synthetic archive status audit failure';`
				trigger = `CREATE CONSTRAINT TRIGGER archive_get_fixture_audit AFTER INSERT ON catalog_audit DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION archive_get_fixture_audit()`
			}
			if _, err := fixtureOwner.Exec(`CREATE FUNCTION archive_get_fixture_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
				IF NEW.action='support.archive.get' THEN ` + effect + ` END IF; RETURN NEW; END $$; ` + trigger); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if _, err := fixtureOwner.Exec(`DROP TRIGGER IF EXISTS archive_get_fixture_audit ON catalog_audit; DROP FUNCTION IF EXISTS archive_get_fixture_audit()`); err != nil {
					t.Error(err)
				}
			})
			f.reject(t, f.readID(mode), f.address(), "", http.StatusServiceUnavailable)
			f.checkAudits(t, 0)
			f.counts(t, 1, 1, 1)
		})
	}
	t.Run("missing-upload-audit", func(t *testing.T) {
		d := newArchiveDownloadFixture(t)
		if _, err := fixtureOwner.Exec(ArchiveGetSchema); err != nil {
			t.Fatal(err)
		}
		f := archiveGetFixture{d.chain.archiveControlFixture}
		f.f.api.Clock = d.now
		f.allow(t)
		f.expect(t, "before", "stored")
		if _, err := fixtureOwner.Exec(`DELETE FROM catalog_audit WHERE action='support.archive.upload.accept' AND request_id=$1`, f.id); err != nil {
			t.Fatal(err)
		}
		f.reject(t, f.readID("missing"), f.address(), "", http.StatusServiceUnavailable)
		f.checkAudits(t, 1)
	})
	t.Run("missing-upload-receipt", func(t *testing.T) {
		d := newArchiveDownloadFixture(t)
		if _, err := fixtureOwner.Exec(ArchiveGetSchema); err != nil {
			t.Fatal(err)
		}
		f := archiveGetFixture{d.chain.archiveControlFixture}
		f.f.api.Clock = d.now
		f.allow(t)
		_, _, until := d.chain.permit(t)
		if d.now().UnixMilli() >= until {
			t.Fatal("expected an active upload window")
		}
		f.expect(t, "before", "stored")
		var removed string
		if err := fixtureOwner.QueryRow(`DELETE FROM managed_support_archive_receipts WHERE command_id=$1 RETURNING archive_id`, f.id).Scan(&removed); err != nil {
			t.Fatal(err)
		}
		var accepted int
		if err := fixtureOwner.QueryRow(`SELECT count(*) FROM catalog_audit WHERE actor=$1 AND request_id=$2 AND target=$3
			AND action='support.archive.upload.accept' AND outcome='allowed'`, f.request.TargetDevice, f.id, removed).Scan(&accepted); err != nil || accepted != 1 {
			t.Fatal("missing original acceptance evidence", accepted, err)
		}
		f.reject(t, f.readID("lost-receipt"), f.address(), "", http.StatusServiceUnavailable)
		f.checkAudits(t, 1)
		d.clock.Store(until)
		d.refreshPrincipal()
		f.expect(t, "window-ended", "expired")
	})
}
