//go:build postgres

package deviceprovisioning

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/supportarchive"
)

type archiveOwnerFixtureReceipt struct {
	id, command, device, key, keyID   string
	zipHash, manifestHash, cipherHash string
	accepted, expires                 time.Time
	archiveBytes                      int
	sealed                            []byte
}

func ownerArchiveSyntheticSHA(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func ownerArchiveFixture(t *testing.T) time.Time {
	t.Helper()
	const reset = `TRUNCATE public.managed_support_archive_ciphertexts,public.managed_support_archive_receipts CASCADE`
	if _, err := fixtureOwner.Exec(supportarchive.OwnerStorageSchema); err != nil {
		t.Fatal("disposable owner archive migration", err)
	}
	if _, err := fixtureOwner.Exec(reset); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := fixtureOwner.Exec(reset); err != nil {
			t.Error(err)
		}
	})
	return time.UnixMilli(1_800_000_000_000)
}

func newArchiveOwnerReceipt(t *testing.T, label string, expires time.Time) archiveOwnerFixtureReceipt {
	t.Helper()
	command := identity.Hash([]byte(t.Name() + "/" + label))
	id := identity.Hash([]byte("syn443/support-archive/receipt/v1\x00" + command))
	r := archiveOwnerFixtureReceipt{
		id: id, command: command, device: "synthetic-archive-device", key: identity.Hash([]byte("synthetic archive thumbprint")),
		keyID: "fixture-a", zipHash: ownerArchiveSyntheticSHA([]byte("synthetic archive digest")),
		manifestHash: ownerArchiveSyntheticSHA([]byte("synthetic manifest digest")), accepted: expires.Add(-time.Hour),
		expires: expires, archiveBytes: 256,
	}
	// Pure storage fixture: closed binary header/size, no authorized upload.
	r.sealed = append([]byte("SYN443AR"), 1, byte(len(r.keyID)))
	r.sealed = append(r.sealed, r.keyID...)
	r.sealed = append(r.sealed, bytes.Repeat([]byte{42}, r.archiveBytes+28)...)
	r.cipherHash = ownerArchiveSyntheticSHA(r.sealed)
	return r
}

func writeArchiveOwnerFixture(t *testing.T, r archiveOwnerFixtureReceipt, child bool) error {
	t.Helper()
	tx, err := fixtureOwner.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err = tx.Exec(`INSERT INTO public.managed_support_archive_receipts
	 (archive_id,command_id,device_id,key_thumbprint,approved_zip_sha256,approved_manifest_sha256,ciphertext_sha256,
	  archive_bytes,key_id,accepted_at_ms,expires_at_ms) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
		r.id, r.command, r.device, r.key, r.zipHash, r.manifestHash, r.cipherHash, r.archiveBytes,
		r.keyID, r.accepted.UnixMilli(), r.expires.UnixMilli()); err != nil {
		return err
	}
	if child {
		if _, err = tx.Exec(`INSERT INTO public.managed_support_archive_ciphertexts(archive_id,ciphertext) VALUES($1,$2)`, r.id, r.sealed); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func requireArchiveOwnerState(t *testing.T, r archiveOwnerFixtureReceipt, stored bool, auditCount int) {
	t.Helper()
	var metadata, ciphertext, audits int
	if err := fixtureOwner.QueryRow(`SELECT
	 (SELECT count(*) FROM public.managed_support_archive_receipts WHERE archive_id=$1),
	 (SELECT count(*) FROM public.managed_support_archive_ciphertexts WHERE archive_id=$1),
	 (SELECT count(*) FROM public.catalog_audit WHERE action='support.archive.purge' AND request_id=$2
	  AND target=$1 AND before_hash=$3 AND outcome='allowed')`, r.id, r.command, r.cipherHash).
		Scan(&metadata, &ciphertext, &audits); err != nil || (metadata == 1) != stored || (ciphertext == 1) != stored || audits != auditCount {
		t.Fatal("archive custody or audit stages changed unexpectedly", err)
	}
}

func TestSupportArchiveOwnerStorageRequiresImmutableReceiptAndCiphertext(t *testing.T) {
	now := ownerArchiveFixture(t)
	receipt := newArchiveOwnerReceipt(t, "first", now)
	if err := writeArchiveOwnerFixture(t, receipt, true); err != nil {
		t.Fatal("closed synthetic owner receipt could not be written", err)
	}
	if err := writeArchiveOwnerFixture(t, receipt, true); err == nil {
		t.Fatal("a command gained a second receipt")
	}
	for _, query := range []string{
		`UPDATE public.managed_support_archive_receipts SET expires_at_ms=expires_at_ms+1 WHERE archive_id=$1`,
		`UPDATE public.managed_support_archive_ciphertexts SET ciphertext=ciphertext WHERE archive_id=$1`,
		`DELETE FROM public.managed_support_archive_ciphertexts WHERE archive_id=$1`,
	} {
		if _, err := fixtureOwner.Exec(query, receipt.id); err == nil {
			t.Fatal("first receipt or separately stored ciphertext was mutable")
		}
	}
	for label, mutate := range map[string]func(*archiveOwnerFixtureReceipt){
		"wrong ID":    func(r *archiveOwnerFixtureReceipt) { r.id = identity.Hash([]byte("synthetic substituted ID")) },
		"expired TTL": func(r *archiveOwnerFixtureReceipt) { r.expires = r.accepted },
		"lifetime cap": func(r *archiveOwnerFixtureReceipt) {
			r.expires = r.accepted.Add(supportarchive.MaxArchiveRetention + time.Millisecond)
		},
		"too much data": func(r *archiveOwnerFixtureReceipt) { r.archiveBytes = supportarchive.MaxArchiveBytes + 1 },
		"size mismatch": func(r *archiveOwnerFixtureReceipt) { r.archiveBytes++ },
		"other version": func(r *archiveOwnerFixtureReceipt) {
			r.sealed[8] = 2
			r.cipherHash = ownerArchiveSyntheticSHA(r.sealed)
		},
		"wrong key ID":         func(r *archiveOwnerFixtureReceipt) { r.keyID = "fixture-b" },
		"ciphertext mismatch":  func(r *archiveOwnerFixtureReceipt) { r.sealed[len(r.sealed)-1] ^= 1 },
		"open manifest digest": func(r *archiveOwnerFixtureReceipt) { r.manifestHash = "synthetic opaque string" },
	} {
		t.Run(label, func(t *testing.T) {
			bad := newArchiveOwnerReceipt(t, label, now)
			mutate(&bad)
			if err := writeArchiveOwnerFixture(t, bad, true); err == nil {
				t.Fatal("invalid receipt or encrypted envelope committed")
			}
			requireArchiveOwnerState(t, bad, false, 0)
		})
	}
	withoutChild := newArchiveOwnerReceipt(t, "no ciphertext", now)
	if err := writeArchiveOwnerFixture(t, withoutChild, false); err == nil {
		t.Fatal("partial archive metadata could commit without ciphertext")
	}
	requireArchiveOwnerState(t, withoutChild, false, 0)
	var actual []byte
	var deadline int64
	if err := fixtureOwner.QueryRow(`SELECT c.ciphertext,r.expires_at_ms FROM public.managed_support_archive_receipts r
	 JOIN public.managed_support_archive_ciphertexts c USING(archive_id) WHERE r.archive_id=$1`, receipt.id).
		Scan(&actual, &deadline); err != nil || !bytes.Equal(actual, receipt.sealed) || deadline != receipt.expires.UnixMilli() {
		t.Fatal("invalid storage attempt changed the first archive or deadline", err)
	}
}

func TestSupportArchiveOwnerRetentionHonorsExpiryBatchAndHeldRows(t *testing.T) {
	now := ownerArchiveFixture(t)
	held := newArchiveOwnerReceipt(t, "held", now.Add(-time.Millisecond))
	due := newArchiveOwnerReceipt(t, "due", now)
	future := newArchiveOwnerReceipt(t, "future", now.Add(time.Millisecond))
	for _, r := range []archiveOwnerFixtureReceipt{held, due, future} {
		if err := writeArchiveOwnerFixture(t, r, true); err != nil {
			t.Fatal(err)
		}
	}
	tx, err := fixtureOwner.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err = tx.Exec(`SELECT archive_id FROM public.managed_support_archive_receipts WHERE archive_id=$1 FOR UPDATE`, held.id); err != nil {
		t.Fatal(err)
	}
	if purged, err := supportarchive.PurgeExpired(t.Context(), fixtureOwner, now, 1); err != nil || purged != 1 {
		t.Fatal("one bounded purge did not skip held work", err)
	}
	requireArchiveOwnerState(t, held, true, 0)
	requireArchiveOwnerState(t, due, false, 1)
	requireArchiveOwnerState(t, future, true, 0)
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if purged, err := supportarchive.PurgeExpired(t.Context(), fixtureOwner, now, 1); err != nil || purged != 1 {
		t.Fatal("formerly held expired archive was not purged", err)
	}
	requireArchiveOwnerState(t, held, false, 1)
	requireArchiveOwnerState(t, future, true, 0)
	if purged, err := supportarchive.PurgeExpired(t.Context(), fixtureOwner, now, 1); err != nil || purged != 0 {
		t.Fatal("replayed maintenance crossed exact expiry or duplicated an audit", err)
	}
}

func TestSupportArchiveOwnerRetentionRollsBackWithoutExactAudit(t *testing.T) {
	for _, silent := range []bool{false, true} {
		label := "audit raises"
		if silent {
			label = "audit drops row"
		}
		t.Run(label, func(t *testing.T) {
			now := ownerArchiveFixture(t)
			first, second := newArchiveOwnerReceipt(t, "first", now), newArchiveOwnerReceipt(t, "second", now)
			for _, r := range []archiveOwnerFixtureReceipt{first, second} {
				if err := writeArchiveOwnerFixture(t, r, true); err != nil {
					t.Fatal(err)
				}
			}
			_, err := fixtureOwner.Exec(`CREATE TABLE support_archive_audit_test_gate(command_id text PRIMARY KEY,silent boolean NOT NULL);
			 CREATE FUNCTION support_archive_audit_test_gate() RETURNS trigger LANGUAGE plpgsql AS $$
			 DECLARE ignored boolean;
			 BEGIN
			  IF NEW.action='support.archive.purge' THEN
			   SELECT g.silent INTO ignored FROM support_archive_audit_test_gate g WHERE g.command_id=NEW.request_id;
			   IF FOUND THEN
			    IF ignored THEN RETURN NULL; END IF;
			    RAISE EXCEPTION 'synthetic required audit unavailable';
			   END IF;
			  END IF;
			  RETURN NEW;
			 END$$;
			 CREATE TRIGGER support_archive_audit_test_gate BEFORE INSERT ON public.catalog_audit
			 FOR EACH ROW EXECUTE FUNCTION support_archive_audit_test_gate()`)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if _, err := fixtureOwner.Exec(`DROP TRIGGER IF EXISTS support_archive_audit_test_gate ON public.catalog_audit;
				 DROP FUNCTION IF EXISTS support_archive_audit_test_gate(); DROP TABLE IF EXISTS support_archive_audit_test_gate`); err != nil {
					t.Error(err)
				}
			})
			if _, err = fixtureOwner.Exec(`INSERT INTO support_archive_audit_test_gate VALUES($1,$2)`, second.command, silent); err != nil {
				t.Fatal(err)
			}
			if purged, err := supportarchive.PurgeExpired(t.Context(), fixtureOwner, now, 2); purged != 0 ||
				!errors.Is(err, supportarchive.ErrStorageUnavailable) {
				t.Fatal("missing audit did not reject the whole purge", err)
			}
			requireArchiveOwnerState(t, first, true, 0)
			requireArchiveOwnerState(t, second, true, 0)
		})
	}
}

func TestSupportArchiveOwnerStorageDeniesRuntimeAndUnboundedCleanup(t *testing.T) {
	now := ownerArchiveFixture(t)
	receipt := newArchiveOwnerReceipt(t, "first", now)
	if err := writeArchiveOwnerFixture(t, receipt, true); err != nil {
		t.Fatal(err)
	}
	for _, db := range []*sql.DB{fixtureControl, fixtureDevice, fixtureSigner, fixtureSourceWorker} {
		var rawAccess bool
		if err := db.QueryRow(`SELECT EXISTS(SELECT 1 FROM (VALUES('public.managed_support_archive_receipts'),
		 ('public.managed_support_archive_ciphertexts')) tbl(name)
		 WHERE has_table_privilege(current_user,tbl.name,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
		  OR has_any_column_privilege(current_user,tbl.name,'SELECT,INSERT,UPDATE,REFERENCES'))`).Scan(&rawAccess); err != nil || rawAccess {
			t.Fatal("runtime role gained raw archive privileges", err)
		}
		if purged, err := supportarchive.PurgeExpired(t.Context(), db, now, 1); purged != 0 ||
			!errors.Is(err, supportarchive.ErrStorageDenied) {
			t.Fatal("runtime role reached owner retention", err)
		}
	}
	for _, input := range []struct {
		at    time.Time
		batch int
	}{{time.Time{}, 1}, {now.Add(time.Microsecond), 1}, {now, 0}, {now, supportarchive.MaxArchivePurgeBatch + 1}} {
		if purged, err := supportarchive.PurgeExpired(t.Context(), fixtureOwner, input.at, input.batch); purged != 0 ||
			!errors.Is(err, supportarchive.ErrInvalid) {
			t.Fatal("invalid trusted cutoff or batch reached retention", err)
		}
	}
	requireArchiveOwnerState(t, receipt, true, 0)
}
