//go:build postgres

package deviceprovisioning

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
	"github.com/nd4y/syn443-control-plane/internal/supportarchive"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusauthority"
)

type archiveDownloadFixture struct {
	chain    *archivePolicyWorkerFixture
	upload   *archiveDeviceStoreFixture
	download *enrollment.SupportArchiveDownloader
	clock    atomic.Int64
	frame    []byte
	zip      []byte
	head     supportstatusauthority.EpochHead
}

func newArchiveDownloadFixture(t *testing.T) *archiveDownloadFixture {
	t.Helper()
	ownerArchiveFixture(t)
	f := newArchivePolicyWorkerFixture(t, true)
	for _, schema := range []string{SupportArchiveDeviceStorageSchema, SupportArchiveDeviceSchema, SupportArchiveDeviceRoles, SupportArchiveDeviceStoreSchema, SupportArchiveDownloadSchema} {
		if _, err := fixtureOwner.Exec(schema); err != nil {
			t.Fatal("disposable download prerequisite", err)
		}
	}
	created, err := f.policy.RunOnce(t.Context(), f.at)
	if err != nil || !created {
		t.Fatal("actual restricted POLICY issuance", err)
	}
	permit, issued, _ := f.permit(t)
	raw, _, _, _, _, _, _ := f.stored(t)
	command, err := supportarchive.DecodeCommand(raw)
	if err != nil {
		t.Fatal(err)
	}
	body, status := f.f.n.f.deviceCall(t, f.f.n.deviceStore, "/v1/invitations/complete", f.f.n.claim, identity.Hash([]byte("synthetic retained archive session")))
	var complete invitation.Completion
	if status != http.StatusOK || json.Unmarshal(body, &complete) != nil || complete.Session.DeviceID != command.TargetDevice {
		t.Fatal("actual device session", status)
	}
	api := f.f.n.f.invitationAPI(t, f.f.n.deviceStore)
	codec, err := supportarchive.NewCiphertextCodec("synthetic-download", bytes.Repeat([]byte{49}, 32))
	if err != nil {
		t.Fatal(err)
	}
	at := time.UnixMilli(issued + 1000)
	base := &archiveDeviceReadFixture{archivePolicyFixture: f.archivePolicyFixture, api: api, session: complete.Session, first: ArchiveOwnerPermit{Command: command, Compact: string(permit)}, at: at}
	out := &archiveDownloadFixture{chain: f, upload: &archiveDeviceStoreFixture{archiveDeviceReadFixture: base, codec: codec}}
	out.clock.Store(at.UnixMilli())
	out.head = func(context.Context) (int64, error) { return f.f.head.Load(), nil }
	api.Clock = out.now
	api.Roots = f.policy.policyRoots
	if err = api.InstallSupportArchive(out.head, f.policy.configRoots, codec, 15*time.Minute); err != nil {
		t.Fatal("actual restricted upload install", err)
	}
	out.frame, _ = out.upload.upload(t, false)
	parts, err := supportarchive.ParseUpload(out.frame)
	if err != nil {
		t.Fatal(err)
	}
	out.zip = bytes.Clone(parts.Archive)
	if reply := out.upload.call(t, "/v1/device/support-archive/upload", out.frame); reply.Code != http.StatusOK {
		t.Fatal("real DPoP upload prerequisite", reply.Code)
	}
	out.upload.rows(t, 1)
	firstWire, _, _, _ := out.upload.stored(t)
	firstReceipt, err := supportarchive.DecodeUploadReceipt(firstWire)
	if err != nil {
		t.Fatal("actual first server receipt", err)
	}
	// Anchor to actual acceptance after server work, not the earlier fixed
	// fixture input. This does not depend on scheduler or SQL execution speed.
	out.clock.Store(firstReceipt.AcceptedAtMs + 1000)
	f.f.grant(t, "support.archive.download", command.TargetDevice, at.Add(time.Hour))
	out.resetDownloader(t, out.head, codec)
	return out
}

func (f *archiveDownloadFixture) now() time.Time { return time.UnixMilli(f.clock.Load()) }
func (f *archiveDownloadFixture) resetDownloader(t *testing.T, head supportstatusauthority.EpochHead, codec *supportarchive.CiphertextCodec) {
	t.Helper()
	var err error
	f.download, err = enrollment.NewSupportArchiveDownloader(t.Context(), f.upload.api.Store, f.chain.f.control.Verifier, f.upload.api.Origin, f.chain.f.control.AssuranceACR, head, f.chain.policy.configRoots, f.chain.policy.policyRoots, codec, f.now)
	if err != nil {
		t.Fatal("restricted exact-role downloader", err)
	}
}
func (f *archiveDownloadFixture) input(t *testing.T, label string) (string, string, []byte) {
	t.Helper()
	raw, err := archiveCanonical(map[string]any{"version": 1, "action": "support.archive.download", "requestId": identity.Hash([]byte("synthetic download " + label)), "payload": map[string]string{"targetDevice": f.chain.request.TargetDevice, "commandId": f.chain.id}})
	if err != nil {
		t.Fatal(err)
	}
	token := strings.Repeat("synthetic-control-token-", 2)
	return token, signed(t, f.chain.f.n.f.key, f.upload.api.Origin+enrollment.SupportArchiveDownloadPath, token, "", raw, f.now()), raw
}
func (f *archiveDownloadFixture) audits(t *testing.T) int {
	t.Helper()
	var count int
	if err := fixtureOwner.QueryRow(`SELECT count(*) FROM catalog_audit WHERE action='support.archive.download'`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}
func (f *archiveDownloadFixture) deny(t *testing.T, label string) {
	t.Helper()
	token, proof, raw := f.input(t, label)
	called := false
	err := f.download.Download(t.Context(), token, proof, raw, func(context.Context, []byte, enrollment.SupportArchiveDownloadBounds) error {
		called = true
		return nil
	})
	if err == nil || called {
		t.Fatal("denied download released plaintext")
	}
}
func (f *archiveDownloadFixture) refreshPrincipal() {
	f.chain.f.n.f.v.p.Expires = f.now().Unix() + 300
	f.chain.f.n.f.v.p.AuthTime = f.now().Unix()
}

func TestSupportArchiveDownloadJoinsRealUploadAndAuditsExactReleasedZIP(t *testing.T) {
	f := newArchiveDownloadFixture(t)
	wire, sealed, binding, manifest := f.upload.stored(t)
	token, proof, raw := f.input(t, "first")
	var borrowed []byte
	err := f.download.Download(t.Context(), token, proof, raw, func(ctx context.Context, zip []byte, b enrollment.SupportArchiveDownloadBounds) error {
		if ctx.Err() != nil || f.audits(t) != 1 || !bytes.Equal(zip, f.zip) || b.Bytes != len(zip) || !b.Deadline.After(f.now()) {
			t.Fatal("plaintext before exact durable audit or wrong bytes")
		}
		borrowed = zip
		return nil
	})
	if err != nil || len(borrowed) == 0 || !bytes.Equal(borrowed, make([]byte, len(borrowed))) {
		t.Fatal("release or borrowed buffer clearing", err)
	}
	nw, ns, nb, nm := f.upload.stored(t)
	if !bytes.Equal(wire, nw) || !bytes.Equal(sealed, ns) || binding != nb || manifest != nm {
		t.Fatal("download rewrote immutable first storage")
	}
	// The same proof is rejected even after the much shorter release budget.
	f.clock.Add(6000)
	if err = f.download.Download(t.Context(), token, proof, raw, func(context.Context, []byte, enrollment.SupportArchiveDownloadBounds) error {
		t.Fatal("replayed proof released bytes")
		return nil
	}); err == nil || f.audits(t) != 1 {
		t.Fatal("DPoP replay after release budget")
	}
}

func TestSupportArchiveDownloadRequiresExactDeviceGrantAndFreshMFA(t *testing.T) {
	for _, change := range []string{"absent", "foreign-device", "wrong-action", "stale-mfa", "no-amr", "foreign-proof", "body-substitution"} {
		t.Run(change, func(t *testing.T) {
			f := newArchiveDownloadFixture(t)
			switch change {
			case "absent", "foreign-device", "wrong-action":
				if _, err := fixtureOwner.Exec(`DELETE FROM catalog_acl WHERE action='support.archive.download'`); err != nil {
					t.Fatal(err)
				}
				if change == "foreign-device" {
					f.chain.f.grant(t, "support.archive.download", "device-foreign", f.now().Add(time.Hour))
				}
				if change == "wrong-action" {
					f.chain.f.grant(t, "support.status.result.read", f.chain.request.TargetDevice, f.now().Add(time.Hour))
				}
			case "stale-mfa":
				f.chain.f.n.f.v.p.AuthTime = f.now().Unix() - 600
			case "no-amr":
				f.chain.f.n.f.v.p.Methods = nil
			}
			token, proof, raw := f.input(t, change)
			if change == "foreign-proof" {
				proof = signed(t, f.chain.f.n.f.phone, f.upload.api.Origin+enrollment.SupportArchiveDownloadPath, token, "", raw, f.now())
			}
			if change == "body-substitution" {
				raw = append(raw, ' ')
			}
			err := f.download.Download(t.Context(), token, proof, raw, func(context.Context, []byte, enrollment.SupportArchiveDownloadBounds) error {
				t.Fatal("wrong caller authority released bytes")
				return nil
			})
			if err == nil || f.audits(t) != 0 {
				t.Fatal("missing exact current read authorization")
			}
		})
	}
}

func TestSupportArchiveDownloadRetainedReadPreservesFirstBytesWithoutRenewingUpload(t *testing.T) {
	f := newArchiveDownloadFixture(t)
	_, _, expiry := f.chain.permit(t)
	f.clock.Store(expiry + 1000)
	f.refreshPrincipal()
	first, sealed, binding, _ := f.upload.stored(t)
	for _, label := range []string{"retained-first", "retained-retry"} {
		token, proof, raw := f.input(t, label)
		if err := f.download.Download(t.Context(), token, proof, raw, func(_ context.Context, zip []byte, _ enrollment.SupportArchiveDownloadBounds) error {
			if !bytes.Equal(zip, f.zip) {
				t.Fatal("retained bytes changed")
			}
			return nil
		}); err != nil {
			t.Fatal("valid retained read after upload expiry", err)
		}
	}
	got, cipher, bound, _ := f.upload.stored(t)
	if !bytes.Equal(first, got) || !bytes.Equal(sealed, cipher) || binding != bound || f.audits(t) != 2 {
		t.Fatal("read renewed first receipt or storage")
	}
	if reply := f.upload.call(t, "/v1/device/support-archive/upload", f.frame); reply.Code != http.StatusForbidden {
		t.Fatal("retained read revived expired upload", reply.Code)
	}
	f.clock.Store(binding.ExpiresAtMs)
	f.refreshPrincipal()
	f.deny(t, "retention-equality")
	if f.audits(t) != 2 {
		t.Fatal("expired read produced allowed audit")
	}
}

func TestSupportArchiveDownloadRejectsRevokedRegrantedDeviceAndEpoch(t *testing.T) {
	for _, change := range []string{"request-regrant", "reader-revoke", "device-revoke", "account-revoke", "epoch", "floor"} {
		t.Run(change, func(t *testing.T) {
			f := newArchiveDownloadFixture(t)
			var err error
			switch change {
			case "request-regrant":
				_, err = fixtureOwner.Exec(`DELETE FROM catalog_acl WHERE actor=$1 AND action='support.archive.request' AND target_id=$2`, f.chain.f.n.actor.ID, f.chain.request.TargetDevice)
				if err == nil {
					f.chain.f.grant(t, supportarchive.RequestGrant, f.chain.request.TargetDevice, f.now().Add(time.Hour))
				}
			case "reader-revoke":
				_, err = fixtureOwner.Exec(`DELETE FROM catalog_acl WHERE action='support.archive.download'`)
			case "device-revoke":
				_, err = fixtureOwner.Exec(`UPDATE identity_devices SET active=false WHERE id=$1`, f.chain.request.TargetDevice)
			case "account-revoke":
				_, err = fixtureOwner.Exec(`UPDATE identity_accounts SET enabled=false WHERE owner=$1`, f.chain.f.n.f.owner)
			case "epoch":
				f.chain.f.head.Add(1)
			case "floor":
				_, err = fixtureOwner.Exec(`UPDATE managed_support_status_device_floors SET floor=floor+1 WHERE device=$1`, f.chain.request.TargetDevice)
			}
			if err != nil {
				t.Fatal("synthetic authority change", err)
			}
			f.deny(t, change)
			if f.audits(t) != 0 {
				t.Fatal("revoked authority audited as allowed")
			}
		})
	}
}

func TestSupportArchiveDownloadRejectsBrokenFirstLineageAndCiphertext(t *testing.T) {
	for _, change := range []string{"approve-audit", "issue-audit", "upload-audit-missing", "upload-audit-altered", "storage-key"} {
		t.Run(change, func(t *testing.T) {
			f := newArchiveDownloadFixture(t)
			first, sealed, binding, manifest := f.upload.stored(t)
			if change == "storage-key" {
				bad, err := supportarchive.NewCiphertextCodec("synthetic-download", bytes.Repeat([]byte{50}, 32))
				if err != nil {
					t.Fatal(err)
				}
				f.resetDownloader(t, f.head, bad)
			} else {
				action := map[string]string{"approve-audit": "support.archive.approve", "issue-audit": "support.archive.issue", "upload-audit-missing": "support.archive.upload.accept", "upload-audit-altered": "support.archive.upload.accept"}[change]
				query := `DELETE FROM catalog_audit WHERE action=$1`
				if change == "upload-audit-altered" {
					query = `UPDATE catalog_audit SET after_hash='synthetic-altered' WHERE action=$1`
				}
				if _, err := fixtureOwner.Exec(query, action); err != nil {
					t.Fatal("disposable owner corruption", err)
				}
			}
			f.deny(t, change)
			got, cipher, bound, m := f.upload.stored(t)
			if f.audits(t) != 0 || !bytes.Equal(first, got) || !bytes.Equal(sealed, cipher) || binding != bound || manifest != m {
				t.Fatal("invalid first chain modified storage or released")
			}
		})
	}
}

func TestSupportArchiveDownloadAuditFailureWithholdsAllPlaintext(t *testing.T) {
	f := newArchiveDownloadFixture(t)
	_, err := fixtureOwner.Exec(`CREATE FUNCTION synthetic_archive_download_audit_fail() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.action='support.archive.download' THEN RETURN NULL; END IF; RETURN NEW; END$$;
 CREATE TRIGGER synthetic_archive_download_audit_fail BEFORE INSERT ON catalog_audit FOR EACH ROW EXECUTE FUNCTION synthetic_archive_download_audit_fail()`)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := fixtureOwner.Exec(`DROP TRIGGER synthetic_archive_download_audit_fail ON catalog_audit;DROP FUNCTION synthetic_archive_download_audit_fail()`); err != nil {
			t.Error(err)
		}
	})
	token, proof, raw := f.input(t, "audit-fail")
	err = f.download.Download(t.Context(), token, proof, raw, func(context.Context, []byte, enrollment.SupportArchiveDownloadBounds) error {
		t.Fatal("failed audit released bytes")
		return nil
	})
	if !errors.Is(err, enrollment.ErrUnavailable) || f.audits(t) != 0 {
		t.Fatal("audit failure did not roll back", err)
	}
	var proofs int
	if err = fixtureOwner.QueryRow(`SELECT count(*) FROM catalog_proofs WHERE actor=$1 AND jti=$2`, f.chain.f.n.actor.ID, downloadProofJTI(t, proof, token, raw, f)).Scan(&proofs); err != nil || proofs != 0 {
		t.Fatal("failed read consumed staged DPoP", err)
	}
}
func downloadProofJTI(t *testing.T, compact, token string, raw []byte, f *archiveDownloadFixture) string {
	t.Helper()
	p, err := identity.VerifyProof(compact, identity.ProofContext{Method: "POST", URI: f.upload.api.Origin + enrollment.SupportArchiveDownloadPath, Token: token, BodyHash: identity.Hash(raw), Now: f.now()})
	if err != nil {
		t.Fatal(err)
	}
	return p.Claims.Jti
}

func TestSupportArchiveDownloadDeadlineAndRevocationFenceAfterLocksAndCommit(t *testing.T) {
	for _, change := range []string{"postcommit-revoke", "postcommit-regrant", "postcommit-deadline", "postcommit-epoch"} {
		t.Run(change, func(t *testing.T) {
			f := newArchiveDownloadFixture(t)
			var fired atomic.Bool
			head := func(ctx context.Context) (int64, error) {
				var n int
				if err := fixtureOwner.QueryRowContext(ctx, `SELECT count(*) FROM catalog_audit WHERE action='support.archive.download'`).Scan(&n); err != nil {
					return 0, err
				}
				if n == 1 && fired.CompareAndSwap(false, true) {
					switch change {
					case "postcommit-revoke", "postcommit-regrant":
						if _, err := fixtureOwner.ExecContext(ctx, `DELETE FROM catalog_acl WHERE action='support.archive.download'`); err != nil {
							return 0, err
						}
						if change == "postcommit-regrant" {
							f.chain.f.grant(t, "support.archive.download", f.chain.request.TargetDevice, f.now().Add(time.Hour))
						}
					case "postcommit-deadline":
						f.clock.Add(5000)
					case "postcommit-epoch":
						f.chain.f.head.Add(1)
					}
				}
				return f.chain.f.head.Load(), nil
			}
			f.resetDownloader(t, head, f.upload.codec)
			f.deny(t, change)
			if !fired.Load() || f.audits(t) != 1 {
				t.Fatal("missing commit-visible allowed-attempt/withheld-release witness")
			}
		})
	}
	t.Run("deadline-during-command-lock", func(t *testing.T) {
		f := newArchiveDownloadFixture(t)
		holder, err := fixtureOwner.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer holder.Rollback()
		if _, err = holder.Exec(`SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "support-archive/"+f.chain.id); err != nil {
			t.Fatal(err)
		}
		token, proof, raw := f.input(t, "wait")
		done := make(chan error, 1)
		go func() {
			done <- f.download.Download(t.Context(), token, proof, raw, func(context.Context, []byte, enrollment.SupportArchiveDownloadBounds) error {
				return errors.New("unexpected release")
			})
		}()
		deadline := time.Now().Add(2 * time.Second)
		for {
			var n int
			if err = fixtureOwner.QueryRow(`SELECT count(*) FROM pg_stat_activity WHERE wait_event='advisory' AND query LIKE '%managed_support_archive_download_open%'`).Scan(&n); err != nil {
				t.Fatal(err)
			}
			if n > 0 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("download never waited on exact command")
			}
		}
		f.clock.Add(5000)
		if err = holder.Rollback(); err != nil {
			t.Fatal(err)
		}
		if err = <-done; err == nil || f.audits(t) != 0 {
			t.Fatal("lock wait extended read deadline", err)
		}
	})
}

func TestSupportArchiveDownloadSerializesPurgeAndKeepsRawRuntimeDenied(t *testing.T) {
	f := newArchiveDownloadFixture(t)
	_, _, binding, _ := f.upload.stored(t)
	for _, db := range []*sql.DB{fixtureOwner, fixtureControl, fixtureSigner, fixtureSourceWorker} {
		store, err := enrollment.NewStore(db, bytes.Repeat([]byte{57}, 32))
		if err != nil {
			t.Fatal(err)
		}
		if _, err = enrollment.NewSupportArchiveDownloader(t.Context(), store, f.chain.f.control.Verifier, f.upload.api.Origin, f.chain.f.control.AssuranceACR, f.head, f.chain.policy.configRoots, f.chain.policy.policyRoots, f.upload.codec, f.now); !errors.Is(err, enrollment.ErrDenied) {
			t.Fatal("owner or sibling constructor accepted", err)
		}
	}
	for _, db := range []*sql.DB{fixtureDevice, fixtureControl, fixtureSigner, fixtureSourceWorker} {
		for _, query := range []string{`SELECT ciphertext FROM managed_support_archive_ciphertexts`, `SELECT receipt FROM managed_support_archive_admission_proofs`, `SELECT * FROM managed_support_archive_download_lock('a','b','c',1,1,2)`} {
			if rows, err := db.Query(query); err == nil {
				rows.Close()
				t.Fatal("raw archive authority unexpectedly granted")
			}
		}
	}
	for _, db := range []*sql.DB{fixtureControl, fixtureSigner, fixtureSourceWorker} {
		var execute bool
		if err := db.QueryRow(`SELECT has_function_privilege(current_user,'public.managed_support_archive_download_open(text,text,text,text,text,bigint,bigint,bigint)','EXECUTE')`).Scan(&execute); err != nil || execute {
			t.Fatal("sibling runtime gained read entry", err)
		}
	}
	token, proof, raw := f.input(t, "purge-lock")
	err := f.download.Download(t.Context(), token, proof, raw, func(ctx context.Context, zip []byte, _ enrollment.SupportArchiveDownloadBounds) error {
		count, err := supportarchive.PurgeExpired(ctx, fixtureOwner, time.UnixMilli(binding.ExpiresAtMs), 1)
		if err != nil || count != 0 || !bytes.Equal(zip, f.zip) {
			t.Fatal("purge ignored retained reader lock", count, err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if n, err := supportarchive.PurgeExpired(t.Context(), fixtureOwner, time.UnixMilli(binding.ExpiresAtMs), 1); err != nil || n != 1 {
		t.Fatal("released retained row not purgeable", n, err)
	}
	f.deny(t, "after-purge")
}

func TestSupportArchiveDownloadHTTPReturnsTheAuditedZIPOnly(t *testing.T) {
	f := newArchiveDownloadFixture(t)
	api := f.upload.api
	server := httptest.NewServer(api)
	defer server.Close()
	address := server.URL + enrollment.SupportArchiveDownloadPath
	token, proof, raw := f.input(t, "audited HTTP download")
	call := func(method, uri string, body []byte, rangeHeader bool, expected ...int) ([]byte, http.Header) {
		t.Helper()
		r, err := http.NewRequestWithContext(t.Context(), method, uri, bytes.NewReader(body))
		if err != nil {
			t.Fatal("could not create isolated HTTP request")
		}
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", "DPoP "+token)
		r.Header.Set("DPoP", proof)
		if rangeHeader {
			r.Header.Set("Range", "bytes=0-8")
		}
		response, err := server.Client().Do(r)
		if err != nil {
			t.Fatal("isolated HTTP download transport failed")
		}
		defer response.Body.Close()
		found := false
		for _, status := range expected {
			found = found || response.StatusCode == status
		}
		if !found {
			t.Fatalf("download status %d outside expected %v", response.StatusCode, expected)
		}
		out, err := io.ReadAll(io.LimitReader(response.Body, supportarchive.MaxArchiveBytes+1))
		if err != nil || len(out) > supportarchive.MaxArchiveBytes {
			t.Fatal("isolated HTTP download exceeded response bound")
		}
		return out, response.Header
	}
	call(http.MethodPost, address, raw, false, http.StatusNotFound)
	if err := api.InstallSupportArchiveDownload(t.Context(), f.chain.f.control.Verifier, f.chain.f.control.AssuranceACR); err != nil {
		t.Fatal("could not opt in to audited HTTP download", err)
	}
	call(http.MethodGet, address, raw, false, http.StatusNotFound)
	call(http.MethodPost, address+"?download=true", raw, false, http.StatusNotFound)
	call(http.MethodPost, address, raw, true, http.StatusBadRequest)
	call(http.MethodPost, address, bytes.Repeat([]byte{32}, 1025), false, http.StatusRequestEntityTooLarge)
	if f.audits(t) != 0 {
		t.Fatal("malformed or disabled HTTP request reached archive audit")
	}
	out, headers := call(http.MethodPost, address, raw, false, http.StatusOK)
	if !bytes.Equal(out, f.zip) || headers.Get("Content-Type") != "application/zip" ||
		headers.Get("Content-Disposition") != `attachment; filename="syn443-support.zip"` || headers.Get("Cache-Control") != "no-store" ||
		headers.Get("X-Content-Type-Options") != "nosniff" || f.audits(t) != 1 {
		t.Fatal("HTTP did not release the first exact audited attachment")
	}
	replay, _ := call(http.MethodPost, address, raw, false, http.StatusForbidden, http.StatusUnauthorized)
	if bytes.Equal(replay, f.zip) || f.audits(t) != 1 {
		t.Fatal("replayed operator proof released or audited another download")
	}
}
