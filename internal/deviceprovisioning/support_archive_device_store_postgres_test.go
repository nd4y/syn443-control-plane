//go:build postgres

package deviceprovisioning

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"hash/crc32"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/supportarchive"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusauthority"
)

type archiveDeviceStoreFixture struct {
	*archiveDeviceReadFixture
	codec *supportarchive.CiphertextCodec
}

func newArchiveDeviceStoreFixture(t *testing.T, head supportstatusauthority.EpochHead) *archiveDeviceStoreFixture {
	t.Helper()
	f := newArchiveDeviceReadFixture(t)
	if _, err := fixtureOwner.Exec(SupportArchiveDeviceStoreSchema); err != nil {
		t.Fatal("isolated atomic upload prerequisite", err)
	}
	f.f.n.f.now = f.at
	started := time.Now()
	f.api.Clock = func() time.Time { return f.f.n.f.now.Add(time.Since(started)) }
	f.api.Roots = f.issuer.policyRoots
	codec, err := supportarchive.NewCiphertextCodec("synthetic-archive-http", bytes.Repeat([]byte{27}, 32))
	if err != nil {
		t.Fatal(err)
	}
	if head == nil {
		head = func(context.Context) (int64, error) { return f.f.head.Load(), nil }
	}
	if err = f.api.InstallSupportArchive(head, f.issuer.configRoots, codec, time.Hour); err != nil {
		t.Fatal("restricted explicit install", err)
	}
	return &archiveDeviceStoreFixture{f, codec}
}

func archiveDeviceStoreHash(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

const archiveDeviceHealthV1 = `{"schemaVersion":1,"phase":"Off","reason":"user_stop"}`

func (f *archiveDeviceStoreFixture) upload(t *testing.T, alternate bool) ([]byte, supportarchive.UploadParts) {
	t.Helper()
	return f.uploadProjection(t, alternate, 1, []byte(archiveDeviceHealthV1))
}

func (f *archiveDeviceStoreFixture) uploadProjection(t *testing.T, alternate bool, manifestVersion int, health []byte) ([]byte, supportarchive.UploadParts) {
	t.Helper()
	var rows []map[string]any
	for _, name := range []string{"versions.json", "capabilities.json", "effective-config.json", "health.json", "events.jsonl", "checks.json", "overlay.json", "crashes.json", "native-stacks.json"} {
		row := map[string]any{"name": name, "state": "missing", "reason": "unavailable", "bytes": 0, "sha256": nil}
		if name == "health.json" {
			row["state"], row["reason"], row["bytes"], row["sha256"] = "available", "projection_only", len(health), archiveDeviceStoreHash(health)
		}
		rows = append(rows, row)
	}
	manifest, err := json.Marshal(map[string]any{"schemaVersion": manifestVersion, "product": "SYN443", "complete": false, "components": rows})
	if err != nil {
		t.Fatal(err)
	}
	if alternate {
		manifest = append(manifest, '\n')
	}
	var archive bytes.Buffer
	zw := zip.NewWriter(&archive)
	for i, part := range [][]byte{health, manifest} {
		size := uint64(len(part))
		writer, err := zw.CreateRaw(&zip.FileHeader{Name: []string{"health.json", "manifest.json"}[i], Flags: 0x800, ReaderVersion: 20, Method: zip.Store,
			CRC32: crc32.ChecksumIEEE(part), CompressedSize64: size, UncompressedSize64: size})
		if err != nil {
			t.Fatal(err)
		}
		if _, err = writer.Write(part); err != nil {
			t.Fatal(err)
		}
	}
	if err = zw.Close(); err != nil {
		t.Fatal(err)
	}
	hash, err := supportarchive.CommandHash(f.first.Command)
	if err != nil {
		t.Fatal(err)
	}
	confirmation, err := archiveCanonical(supportarchive.DeviceConfirmation{SchemaVersion: 1, Action: supportarchive.UploadAction, Decision: "approved",
		CommandID: f.id, RequestHash: hash, PermitHash: identity.Hash([]byte(f.first.Compact)), ZIPSHA256: archiveDeviceStoreHash(archive.Bytes()),
		ManifestSHA256: archiveDeviceStoreHash(manifest), ArchiveBytes: archive.Len()})
	if err != nil {
		t.Fatal(err)
	}
	var frame bytes.Buffer
	if err = supportarchive.WriteUpload(&frame, confirmation, manifest, archive.Bytes()); err != nil {
		t.Fatal(err)
	}
	parts, err := supportarchive.ParseUpload(frame.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	return frame.Bytes(), parts
}

const archiveSessionPath = "/v1/device/support-archive/authority"
const archiveUploadMediaV1 = "application/vnd.syn443.support-archive.v1"

func (f *archiveDeviceStoreFixture) httpRequest(t *testing.T, path string, raw, signedBody []byte) *http.Request {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
	r.RemoteAddr = "127.0.0.1:49001"
	r.Header.Set("Content-Type", archiveUploadMediaV1)
	if path == "/v1/device/support-archive/offer" || path == archiveSessionPath {
		r.Header.Set("Content-Type", "application/json")
	}
	r.Header.Set("Authorization", "DPoP "+f.session.AccessToken)
	r.Header.Set("DPoP", signed(t, f.f.n.f.phone, f.api.Origin+path, f.session.AccessToken, f.session.Nonce, signedBody, f.api.Clock()))
	return r
}

func (f *archiveDeviceStoreFixture) call(t *testing.T, path string, raw []byte) *httptest.ResponseRecorder {
	t.Helper()
	reply := httptest.NewRecorder()
	f.api.ServeHTTP(reply, f.httpRequest(t, path, raw, raw))
	return reply
}

func (f *archiveDeviceStoreFixture) rows(t *testing.T, want int) {
	t.Helper()
	id := identity.Hash([]byte("syn443/support-archive/receipt/v1\x00" + f.id))
	for _, query := range []string{
		`SELECT count(*) FROM managed_support_archive_receipts WHERE archive_id=$1`,
		`SELECT count(*) FROM managed_support_archive_ciphertexts WHERE archive_id=$1`,
		`SELECT count(*) FROM managed_support_archive_upload_receipts WHERE archive_id=$1`,
		`SELECT count(*) FROM catalog_audit WHERE action='support.archive.upload.accept' AND target=$1`,
	} {
		var count int
		if err := fixtureOwner.QueryRow(query, id).Scan(&count); err != nil || count != want {
			t.Fatal("atomic archive row count", count, want, err)
		}
	}
}

func (f *archiveDeviceStoreFixture) stored(t *testing.T) (wire, ciphertext []byte, binding supportarchive.CiphertextBinding, manifest string) {
	t.Helper()
	err := fixtureOwner.QueryRow(`SELECT w.wire_receipt,c.ciphertext,r.command_id,r.device_id,r.key_thumbprint,r.approved_zip_sha256,r.expires_at_ms,r.approved_manifest_sha256
	 FROM managed_support_archive_receipts r JOIN managed_support_archive_ciphertexts c USING(archive_id)
	 JOIN managed_support_archive_upload_receipts w USING(archive_id) WHERE r.command_id=$1`, f.id).
		Scan(&wire, &ciphertext, &binding.CommandID, &binding.TargetDevice, &binding.KeyThumbprint, &binding.ApprovedSHA256, &binding.ExpiresAtMs, &manifest)
	if err != nil {
		t.Fatal("read owner custody evidence", err)
	}
	return
}

func TestSupportArchiveDeviceStoreReadsIndependentSessionAuthority(t *testing.T) {
	f := newArchiveDeviceStoreFixture(t, nil)
	raw := []byte("{}")
	check := func(grant string, floor, until int64) {
		t.Helper()
		thumb := f.first.Command.KeyThumbprint
		expected, err := json.Marshal(map[string]any{
			"schemaVersion": 1, "deviceId": f.session.DeviceID, "keyThumbprint": thumb,
			"authorizationBinding": identity.Hash([]byte(thumb + "\x00" + grant)),
			"securityEpoch":        f.f.head.Load(), "revocationFloor": floor,
			"sessionGeneration": f.session.Generation, "untilMs": until,
		})
		reply := f.call(t, archiveSessionPath, raw)
		if err != nil || reply.Code != http.StatusOK || !bytes.Equal(reply.Body.Bytes(), expected) ||
			reply.Header().Get("Content-Type") != "application/json" || reply.Header().Get("Cache-Control") != "no-store" ||
			reply.Header().Get("Date") == "" {
			t.Fatal("archive authority was not the exact canonical device projection", reply.Code)
		}
		f.offers(t, 0)
		f.rows(t, 0)
	}
	check(f.f.n.target.GrantHash, f.first.Command.RevocationFloor, f.session.AccessUntilMs)

	// Rotate the actual access token and nonce. The previous proof still has
	// the right device key but must no longer retrieve any session state.
	previous := f.httpRequest(t, archiveSessionPath, raw, raw)
	refresh := []byte(`{"requestId":"synthetic-archive-session-refresh"}`)
	const path = "/v1/device/session/refresh"
	r := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(refresh))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Authorization", "DPoP "+f.session.RefreshToken)
	r.Header.Set("DPoP", signed(t, f.f.n.f.phone, f.api.Origin+path, f.session.RefreshToken, f.session.Nonce, refresh, f.api.Clock()))
	reply := httptest.NewRecorder()
	f.api.ServeHTTP(reply, r)
	generation := f.session.Generation
	if reply.Code != http.StatusOK || json.Unmarshal(reply.Body.Bytes(), &f.session) != nil || f.session.Generation != generation+1 {
		t.Fatal("archive device generation rotation failed", reply.Code)
	}
	reply = httptest.NewRecorder()
	f.api.ServeHTTP(reply, previous)
	if reply.Code != http.StatusForbidden || reply.Body.String() != "{\"code\":\"access_denied\"}\n" {
		t.Fatal("previous access token returned session authority", reply.Code)
	}
	check(f.f.n.target.GrantHash, f.first.Command.RevocationFloor, f.session.AccessUntilMs)

	// An account change invalidates the pending offer. A session observation
	// must follow the new floor and deadline, never echo the old command.
	grant := identity.Hash([]byte("new synthetic archive grant"))
	until := f.api.Clock().Add(time.Minute).Unix()
	if _, err := fixtureOwner.Exec(`UPDATE identity_accounts SET grant_hash=$2,valid_until=$3 WHERE owner=$1`, f.f.n.target.Owner, grant, until); err != nil {
		t.Fatal(err)
	}
	var floor int64
	if err := fixtureOwner.QueryRow(`SELECT floor FROM managed_support_status_account_floors WHERE owner=$1`, f.f.n.target.Owner).Scan(&floor); err != nil ||
		floor <= f.first.Command.RevocationFloor || until*1000 >= f.session.AccessUntilMs {
		t.Fatal("account floor or deadline did not change", err)
	}
	check(grant, floor, until*1000)
	if got := f.call(t, "/v1/device/support-archive/offer", raw); got.Code != http.StatusNoContent || got.Body.Len() != 0 {
		t.Fatal("session projection authorized a stale archive offer", got.Code)
	}
	f.offers(t, 0)
}

func TestSupportArchiveDeviceStoreRejectsUnboundSessionAuthority(t *testing.T) {
	f := newArchiveDeviceStoreFixture(t, nil)
	raw := []byte("{}")
	request := func() *http.Request { return f.httpRequest(t, archiveSessionPath, raw, raw) }
	send := func(r *http.Request, status int, code string) {
		t.Helper()
		reply := httptest.NewRecorder()
		f.api.ServeHTTP(reply, r)
		if reply.Code != status || code != "" && reply.Body.String() != "{\"code\":\""+code+"\"}\n" {
			t.Fatal("unexpected archive authority response", status, reply.Code)
		}
	}
	r := request()
	r.Method = http.MethodGet
	send(r, http.StatusNotFound, "")
	r = request()
	r.Header.Del("DPoP")
	send(r, http.StatusUnauthorized, "identity_invalid")
	send(f.httpRequest(t, archiveSessionPath, raw, []byte("[]")), http.StatusUnauthorized, "identity_invalid")
	r = request()
	r.Header.Set("DPoP", f.httpRequest(t, "/v1/device/support-archive/offer", raw, raw).Header.Get("DPoP"))
	send(r, http.StatusUnauthorized, "identity_invalid")
	r = request()
	r.Header.Set("DPoP", signed(t, f.f.n.f.key, f.api.Origin+archiveSessionPath, f.session.AccessToken, f.session.Nonce, raw, f.api.Clock()))
	send(r, http.StatusForbidden, "access_denied")
	r = request()
	r.Header.Set("DPoP", signed(t, f.f.n.f.phone, f.api.Origin+archiveSessionPath, f.session.AccessToken, "synthetic-wrong-nonce", raw, f.api.Clock()))
	send(r, http.StatusUnauthorized, "use_dpop_nonce")
	first, replay := request(), request()
	replay.Header.Set("DPoP", first.Header.Get("DPoP"))
	send(first, http.StatusOK, "")
	send(replay, http.StatusUnauthorized, "proof_replayed")

	args := f.args(t, f.at)
	args = append(args[:4], args[5:]...)
	const query = `SELECT * FROM managed_support_archive_device_authority($1,$2,$3,$4,$5,$6,$7)`
	for _, db := range []*sql.DB{fixtureOwner, fixtureControl, fixtureSigner, fixtureSourceWorker} {
		if _, err := db.Exec(query, args...); err == nil {
			t.Fatal("foreign role reached archive session authority")
		}
	}
	for i, other := range []string{"another-device", identity.Hash([]byte("other key")), identity.Hash([]byte("other grant")), "another-session"} {
		wrong := append([]any(nil), args...)
		wrong[i] = other
		if _, err := fixtureDevice.Exec(query, wrong...); err == nil {
			t.Fatal("foreign device scope reached archive session authority", i)
		}
	}
	f.offers(t, 0)
	f.rows(t, 0)
}

func TestSupportArchiveDeviceStoreWithholdsObsoleteSessionAuthority(t *testing.T) {
	raw := []byte("{}")
	var epoch int64
	var proof identity.Proof
	// The DPoP replay row becomes visible to an independent connection only
	// after WithDeviceSession commits. Rotate the external epoch at that point.
	head := func(ctx context.Context) (int64, error) {
		if epoch == 0 {
			return 1, nil
		}
		if proof.Thumbprint != "" {
			var committed bool
			if err := fixtureOwner.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM identity_replays WHERE jkt=$1 AND jti=$2)`,
				proof.Thumbprint, proof.Claims.Jti).Scan(&committed); err != nil {
				return 0, err
			}
			if committed {
				return epoch + 1, nil
			}
		}
		return epoch, nil
	}
	f := newArchiveDeviceStoreFixture(t, head)
	epoch = f.f.head.Load() + 1
	denied := func() {
		t.Helper()
		reply := f.call(t, archiveSessionPath, raw)
		if reply.Code != http.StatusForbidden || reply.Body.String() != "{\"code\":\"access_denied\"}\n" {
			t.Fatal("obsolete device authority disclosed", reply.Code)
		}
	}
	denied()
	epoch = f.f.head.Load()
	request := f.httpRequest(t, archiveSessionPath, raw, raw)
	var err error
	proof, err = identity.VerifyProof(request.Header.Get("DPoP"), identity.ProofContext{
		Method: http.MethodPost, URI: f.api.Origin + archiveSessionPath, Token: f.session.AccessToken,
		Nonce: f.session.Nonce, BodyHash: identity.Hash(raw), Now: f.api.Clock(),
	})
	if err != nil {
		t.Fatal(err)
	}
	reply := httptest.NewRecorder()
	f.api.ServeHTTP(reply, request)
	if reply.Code != http.StatusServiceUnavailable || reply.Body.String() != "{\"code\":\"temporarily_unavailable\"}\n" {
		t.Fatal("epoch rotation after commit disclosed stale authority", reply.Code)
	}
	proof = identity.Proof{}
	if got := f.call(t, archiveSessionPath, raw); got.Code != http.StatusOK {
		t.Fatal("current epoch did not recover session projection", got.Code)
	}
	sessionID := f.args(t, f.at)[3]
	if _, err := fixtureOwner.Exec(`UPDATE identity_sessions SET access_until=$2 WHERE id=$1`, sessionID, f.api.Clock().Unix()); err != nil {
		t.Fatal(err)
	}
	denied()
	if _, err := fixtureOwner.Exec(`UPDATE identity_sessions SET access_until=$2 WHERE id=$1`, sessionID, f.session.AccessUntilMs/1000); err != nil {
		t.Fatal(err)
	}
	if got := f.call(t, archiveSessionPath, raw); got.Code != http.StatusOK {
		t.Fatal("restored synthetic session was not current", got.Code)
	}
	if _, err := fixtureOwner.Exec(`UPDATE identity_devices SET active=false WHERE id=$1`, f.session.DeviceID); err != nil {
		t.Fatal(err)
	}
	denied()
	f.offers(t, 0)
	f.rows(t, 0)
}

func TestSupportArchiveDeviceStoreJoinsRealSignersDPoPAndCiphertext(t *testing.T) {
	f := newArchiveDeviceStoreFixture(t, nil)
	offer := f.call(t, "/v1/device/support-archive/offer", []byte("{}"))
	var response struct {
		Command supportarchive.Command `json:"command"`
		Permit  string                 `json:"permit"`
	}
	var fields map[string]json.RawMessage
	if offer.Code != http.StatusOK || json.Unmarshal(offer.Body.Bytes(), &response) != nil || json.Unmarshal(offer.Body.Bytes(), &fields) != nil || len(fields) != 2 ||
		response.Command != f.first.Command || response.Permit != f.first.Compact || bytes.Contains(offer.Body.Bytes(), f.compact(t)) {
		t.Fatal("exact private-chain portable offer", offer.Code)
	}
	f.offers(t, 1)
	raw, parts := f.upload(t, false)
	accepted := f.call(t, "/v1/device/support-archive/upload", raw)
	receipt, err := supportarchive.DecodeUploadReceipt(accepted.Body.Bytes())
	if accepted.Code != http.StatusOK || err != nil || receipt.UploadHash != identity.Hash(raw) || receipt.CommandID != f.id {
		t.Fatal("real DPoP frame acceptance", accepted.Code, err)
	}
	f.rows(t, 1)
	wire, ciphertext, binding, manifest := f.stored(t)
	if !bytes.Equal(wire, accepted.Body.Bytes()) || binding.ExpiresAtMs < f.first.Command.ExpiresAtMs || bytes.Contains(ciphertext, parts.Archive) {
		t.Fatal("exact first encrypted custody")
	}
	plain, err := f.codec.OpenStored(ciphertext, manifest, binding, f.at)
	if err != nil || !bytes.Equal(plain, parts.Archive) {
		t.Fatal("stored AEAD cannot reopen exact approved ZIP", err)
	}
	clear(plain)
	var proofs, approvals, permits int
	if err = fixtureOwner.QueryRow(`SELECT (SELECT count(*) FROM managed_support_archive_admission_proofs WHERE command_id=$1),
	 (SELECT count(*) FROM managed_support_archive_approvals WHERE command_id=$1),(SELECT count(*) FROM managed_support_archive_permits WHERE command_id=$1)`, f.id).Scan(&proofs, &approvals, &permits); err != nil || proofs != 0 || approvals != 1 || permits != 1 {
		t.Fatal("first real producer lineage", proofs, approvals, permits, err)
	}
	empty := f.call(t, "/v1/device/support-archive/offer", []byte("{}"))
	if empty.Code != http.StatusNoContent || empty.Body.Len() != 0 || empty.Header().Get("Date") == "" {
		t.Fatal("stored offer not empty", empty.Code)
	}
}

func (f *archiveDeviceStoreFixture) verifiedUpload(t *testing.T, seen map[string]bool, media string, body []byte) *httptest.ResponseRecorder {
	t.Helper()
	const path = "/v1/device/support-archive/upload"
	// Verify even when the media type will be rejected before proof validation.
	req := f.httpRequest(t, path, body, body)
	req.Header.Set("Content-Type", media)
	proof, err := identity.VerifyProof(req.Header.Get("DPoP"), identity.ProofContext{
		Method: http.MethodPost, URI: f.api.Origin + path, Token: f.session.AccessToken,
		Nonce: f.session.Nonce, BodyHash: identity.Hash(body), Now: f.api.Clock(),
	})
	if err != nil || proof.Thumbprint != f.first.Command.KeyThumbprint || seen[proof.Claims.Jti] {
		t.Fatal("expected a fresh device proof bound to the exact upload")
	}
	seen[proof.Claims.Jti] = true
	reply := httptest.NewRecorder()
	f.api.ServeHTTP(reply, req)
	return reply
}

func TestSupportArchiveDeviceStoreRejectsUnknownVersions(t *testing.T) {
	f := newArchiveDeviceStoreFixture(t, nil)
	approved, parts := f.upload(t, false)
	seen := make(map[string]bool)
	reject := func(name string, media string, body []byte, status int, response string) {
		t.Helper()
		reply := f.verifiedUpload(t, seen, media, body)
		if reply.Code != status || !bytes.Equal(bytes.TrimSpace(reply.Body.Bytes()), []byte(response)) {
			t.Fatal("unexpected archive version response", name, reply.Code)
		}
		f.rows(t, 0)
	}
	const invalid = `{"code":"invalid_support_archive"}`
	headerV2 := bytes.Clone(approved)
	binary.BigEndian.PutUint16(headerV2[8:10], 2)
	reject("binary header", archiveUploadMediaV1, headerV2, http.StatusBadRequest, invalid)

	// WriteUpload refuses unknown confirmation versions. Replace just the
	// equal-length canonical JSON segment, leaving every hash and length valid.
	confirmation := parts.Confirmation
	confirmation.SchemaVersion = 2
	metadata, err := archiveCanonical(confirmation)
	if err != nil || len(metadata) != len(parts.ConfirmationBytes) || bytes.Equal(metadata, parts.ConfirmationBytes) {
		t.Fatal("failed to isolate the confirmation schema version")
	}
	confirmationV2 := bytes.Clone(approved)
	copy(confirmationV2[supportarchive.UploadHeaderBytes:], metadata)
	reject("confirmation", archiveUploadMediaV1, confirmationV2, http.StatusBadRequest, invalid)
	reject("media type", "application/vnd.syn443.support-archive.v2", approved, http.StatusBadRequest, invalid)

	// Rebuild both copies of the manifest, ZIP checksums and confirmation
	// hashes so the upload passes framing and reaches remote content validation.
	const denied = `{"code":"access_denied"}`
	manifestV2, _ := f.uploadProjection(t, false, 2, []byte(archiveDeviceHealthV1))
	reject("manifest", archiveUploadMediaV1, manifestV2, http.StatusForbidden, denied)
	healthV2, _ := f.uploadProjection(t, false, 1, []byte(`{"schemaVersion":2,"phase":"Off","reason":"user_stop"}`))
	reject("health", archiveUploadMediaV1, healthV2, http.StatusForbidden, denied)

	accepted := f.verifiedUpload(t, seen, archiveUploadMediaV1, approved)
	receipt, err := supportarchive.DecodeUploadReceipt(accepted.Body.Bytes())
	if accepted.Code != http.StatusOK || err != nil || receipt.CommandID != f.id || receipt.UploadHash != identity.Hash(approved) {
		t.Fatal("version one upload failed after rejecting incompatible versions", accepted.Code)
	}
	f.rows(t, 1)
}

func TestSupportArchiveDeviceStoreRejectsUnconfirmedUploadsWithValidDPoP(t *testing.T) {
	f := newArchiveDeviceStoreFixture(t, nil)
	approved, parts := f.upload(t, false)
	seen := make(map[string]bool)
	post := func(body []byte) *httptest.ResponseRecorder {
		t.Helper()
		return f.verifiedUpload(t, seen, archiveUploadMediaV1, body)
	}

	// WriteUpload refuses invalid confirmations. Rebuild only the confirmation
	// segment and its length, preserving the exact manifest and ZIP.
	frame := func(confirmation []byte) []byte {
		header := bytes.Clone(approved[:supportarchive.UploadHeaderBytes])
		binary.BigEndian.PutUint32(header[12:16], uint32(len(confirmation)))
		return bytes.Join([][]byte{header, confirmation, parts.Manifest, parts.Archive}, nil)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(parts.ConfirmationBytes, &fields); err != nil {
		t.Fatal(err)
	}
	original, err := json.Marshal(fields)
	if err != nil || !bytes.Equal(frame(original), approved) {
		t.Fatal("rebuilding the approved frame changed its bytes")
	}
	reject := func(name string, confirmation []byte) {
		t.Helper()
		reply := post(frame(confirmation))
		if reply.Code != http.StatusBadRequest || !bytes.Equal(reply.Body.Bytes(), []byte(`{"code":"invalid_support_archive"}`)) {
			t.Fatal("unconfirmed upload did not receive the closed rejection", name, reply.Code)
		}
		f.rows(t, 0)
	}
	reject("missing confirmation", nil)
	for _, tc := range []struct{ name, decision string }{
		{"missing decision", ""}, {"null decision", "null"},
		{"boolean consent", "true"}, {"declined", `"declined"`},
	} {
		if tc.decision == "" {
			delete(fields, "decision")
		} else {
			fields["decision"] = json.RawMessage(tc.decision)
		}
		changed, err := json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		reject(tc.name, changed)
	}

	// The same live permit and session still admit the original approved bytes.
	accepted := post(approved)
	receipt, err := supportarchive.DecodeUploadReceipt(accepted.Body.Bytes())
	if accepted.Code != http.StatusOK || err != nil || receipt.CommandID != f.id || receipt.UploadHash != identity.Hash(approved) {
		t.Fatal("approved upload failed after rejected decisions", accepted.Code)
	}
	f.rows(t, 1)
	wire, ciphertext, binding, manifest := f.stored(t)
	plain, err := f.codec.OpenStored(ciphertext, manifest, binding, f.at)
	defer clear(plain)
	if err != nil || !bytes.Equal(wire, accepted.Body.Bytes()) || !bytes.Equal(plain, parts.Archive) {
		t.Fatal("only the approved archive and receipt may be stored")
	}
}

func TestSupportArchiveDeviceStoreRejectsHiddenSecretBeforePersistence(t *testing.T) {
	const path = "/v1/device/support-archive/upload"
	const marker = "synthetic-private-diagnostic-canary"
	f := newArchiveDeviceStoreFixture(t, nil)
	link := map[string]any{"transport": "WIFI", "note": marker}
	prepare := func() ([]byte, supportarchive.UploadParts) {
		t.Helper()
		health, err := json.Marshal(map[string]any{"schemaVersion": 1, "phase": "Online", "reason": "required_https_ok",
			"desiredOn": true, "physicalLink": link})
		if err != nil {
			t.Fatal(err)
		}
		return f.uploadProjection(t, false, 1, health)
	}

	// Bind each device confirmation to its exact ZIP and manifest. Only the
	// undeclared nested field differs between the two health projections.
	hidden, parts := prepare()
	delete(link, "note")
	clean, allowed := prepare()
	if _, err := supportarchive.VerifyFrame(parts.Archive, parts.Confirmation.ZIPSHA256, parts.Manifest); err != nil ||
		!bytes.Contains(parts.Archive, []byte(marker)) || bytes.Contains(allowed.Archive, []byte(marker)) {
		t.Fatal("expected a well-formed archive containing the nested marker", err)
	}
	if _, err := supportarchive.VerifyRemoteFrame(parts.Archive, parts.Confirmation.ZIPSHA256, parts.Manifest); !errors.Is(err, supportarchive.ErrInvalid) {
		t.Fatal("remote projection admitted an undeclared nested field", err)
	}
	if _, err := supportarchive.VerifyRemoteFrame(allowed.Archive, allowed.Confirmation.ZIPSHA256, allowed.Manifest); err != nil {
		t.Fatal("clean projection rejected", err)
	}

	wrongProof := httptest.NewRecorder()
	f.api.ServeHTTP(wrongProof, f.httpRequest(t, path, hidden, clean))
	if wrongProof.Code != http.StatusUnauthorized {
		t.Fatal("proof for the clean frame authorized different bytes", wrongProof.Code)
	}
	denied := f.call(t, path, hidden)
	if denied.Code != http.StatusForbidden || !bytes.Equal(bytes.TrimSpace(denied.Body.Bytes()), []byte(`{"code":"access_denied"}`)) {
		t.Fatal("signed upload with hidden content was not rejected safely", denied.Code)
	}
	f.rows(t, 0)

	accepted := f.call(t, path, clean)
	receipt, err := supportarchive.DecodeUploadReceipt(accepted.Body.Bytes())
	if accepted.Code != http.StatusOK || err != nil || receipt.CommandID != f.id || receipt.UploadHash != identity.Hash(clean) {
		t.Fatal("clean upload under the same permit failed", accepted.Code, err)
	}
	f.rows(t, 1)
	wire, ciphertext, binding, manifest := f.stored(t)
	plain, err := f.codec.OpenStored(ciphertext, manifest, binding, f.at)
	defer clear(plain)
	if err != nil || !bytes.Equal(wire, accepted.Body.Bytes()) || !bytes.Equal(plain, allowed.Archive) {
		t.Fatal("stored receipt and archive must match only the clean upload", err)
	}
}

func TestSupportArchiveDeviceStorePreservesExactRetryAndRejectsSubstitution(t *testing.T) {
	f := newArchiveDeviceStoreFixture(t, nil)
	raw, _ := f.upload(t, false)
	first := f.call(t, "/v1/device/support-archive/upload", raw)
	if first.Code != http.StatusOK {
		t.Fatal("first upload", first.Code)
	}
	wire, ciphertext, binding, _ := f.stored(t)
	f.f.n.f.now = f.at.Add(time.Second)
	retry := f.call(t, "/v1/device/support-archive/upload", raw)
	if retry.Code != http.StatusOK || !bytes.Equal(retry.Body.Bytes(), first.Body.Bytes()) {
		t.Fatal("exact raw retry changed receipt", retry.Code)
	}
	changed, _ := f.upload(t, true)
	conflict := f.call(t, "/v1/device/support-archive/upload", changed)
	if conflict.Code != http.StatusConflict {
		t.Fatal("different valid archive replaced first", conflict.Code)
	}
	badProof := httptest.NewRecorder()
	f.api.ServeHTTP(badProof, f.httpRequest(t, "/v1/device/support-archive/upload", raw, changed))
	if badProof.Code != http.StatusUnauthorized {
		t.Fatal("DPoP not bound to complete exact frame", badProof.Code)
	}
	after, encrypted, afterBinding, _ := f.stored(t)
	if !bytes.Equal(wire, after) || !bytes.Equal(ciphertext, encrypted) || binding != afterBinding {
		t.Fatal("retry or conflict mutated custody")
	}
	f.rows(t, 1)
}

func TestSupportArchiveDeviceStoreRollsBackAuditAndCiphertextMutation(t *testing.T) {
	for _, mode := range []string{"drop-audit", "rewrite-audit", "deferred-audit", "mutate-ciphertext"} {
		t.Run(mode, func(t *testing.T) {
			f := newArchiveDeviceStoreFixture(t, nil)
			body := `IF NEW.action='support.archive.upload.accept' THEN RETURN NULL; END IF; RETURN NEW;`
			table := "catalog_audit"
			if mode == "rewrite-audit" {
				body = `IF NEW.action='support.archive.upload.accept' THEN NEW.after_hash=''; END IF; RETURN NEW;`
			}
			if mode == "deferred-audit" {
				body = `IF NEW.action='support.archive.upload.accept' THEN RAISE EXCEPTION 'synthetic archive upload rejection'; END IF; RETURN NEW;`
			}
			if mode == "mutate-ciphertext" {
				table = "managed_support_archive_ciphertexts"
				body = `NEW.ciphertext:=set_byte(NEW.ciphertext,octet_length(NEW.ciphertext)-1,get_byte(NEW.ciphertext,octet_length(NEW.ciphertext)-1)#1); RETURN NEW;`
			}
			if _, err := fixtureOwner.Exec(`CREATE OR REPLACE FUNCTION archive_store_fixture_failure() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN ` + body + ` END $$`); err != nil {
				t.Fatal(err)
			}
			trigger := `CREATE TRIGGER archive_store_fixture_failure BEFORE INSERT ON ` + table + ` FOR EACH ROW EXECUTE FUNCTION archive_store_fixture_failure()`
			if mode == "deferred-audit" {
				trigger = `CREATE CONSTRAINT TRIGGER archive_store_fixture_failure AFTER INSERT ON catalog_audit DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION archive_store_fixture_failure()`
			}
			if _, err := fixtureOwner.Exec(trigger); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if _, err := fixtureOwner.Exec(`DROP TRIGGER IF EXISTS archive_store_fixture_failure ON ` + table + `; DROP FUNCTION IF EXISTS archive_store_fixture_failure()`); err != nil {
					t.Error(err)
				}
			})
			raw, _ := f.upload(t, false)
			reply := f.call(t, "/v1/device/support-archive/upload", raw)
			if reply.Code != http.StatusServiceUnavailable {
				t.Fatal("mutation/audit failure was not opaque rollback", reply.Code)
			}
			f.rows(t, 0)
		})
	}
}

func TestSupportArchiveDeviceStoreRejectsRevokedRegrantedAndExpiredAuthority(t *testing.T) {
	for _, mode := range []string{"revoked", "regranted", "epoch", "deadline", "retry-revoked", "retry-deadline"} {
		t.Run(mode, func(t *testing.T) {
			f := newArchiveDeviceStoreFixture(t, nil)
			raw, _ := f.upload(t, false)
			stored := mode == "retry-revoked" || mode == "retry-deadline"
			if stored && f.call(t, "/v1/device/support-archive/upload", raw).Code != http.StatusOK {
				t.Fatal("first retry prerequisite")
			}
			switch mode {
			case "revoked", "regranted", "retry-revoked":
				if _, err := fixtureOwner.Exec(`DELETE FROM catalog_acl WHERE actor=$1 AND action='support.archive.request' AND target_id=$2`, f.f.n.actor.ID, f.request.TargetDevice); err != nil {
					t.Fatal(err)
				}
				if mode == "regranted" {
					f.f.grant(t, supportarchive.RequestGrant, f.request.TargetDevice, f.at.Add(time.Hour))
				}
			case "epoch":
				f.f.head.Add(1)
			case "deadline", "retry-deadline":
				var until int64
				if err := fixtureOwner.QueryRow(`SELECT expires_at_ms FROM managed_support_archive_permits WHERE command_id=$1`, f.id).Scan(&until); err != nil {
					t.Fatal(err)
				}
				f.f.n.f.now = time.UnixMilli(until)
			}
			reply := f.call(t, "/v1/device/support-archive/upload", raw)
			if reply.Code != http.StatusForbidden {
				t.Fatal("obsolete authority accepted or replayed", reply.Code)
			}
			want := 0
			if stored {
				want = 1
			}
			f.rows(t, want)
		})
	}
}

func TestSupportArchiveDeviceStoreSerializesConcurrentExactUploads(t *testing.T) {
	f := newArchiveDeviceStoreFixture(t, nil)
	raw, _ := f.upload(t, false)
	requests := []*http.Request{f.httpRequest(t, "/v1/device/support-archive/upload", raw, raw), f.httpRequest(t, "/v1/device/support-archive/upload", raw, raw)}
	start := make(chan struct{})
	done := make(chan *httptest.ResponseRecorder, 2)
	for _, r := range requests {
		go func(r *http.Request) {
			<-start
			reply := httptest.NewRecorder()
			f.api.ServeHTTP(reply, r)
			done <- reply
		}(r)
	}
	close(start)
	a, b := <-done, <-done
	if a.Code != http.StatusOK || b.Code != http.StatusOK || !bytes.Equal(a.Body.Bytes(), b.Body.Bytes()) {
		t.Fatal("concurrent first upload diverged", a.Code, b.Code)
	}
	f.rows(t, 1)
}

func TestSupportArchiveDeviceStoreRequiresFirstAcceptanceAudit(t *testing.T) {
	for _, mode := range []string{"missing", "altered"} {
		t.Run(mode, func(t *testing.T) {
			f := newArchiveDeviceStoreFixture(t, nil)
			raw, _ := f.upload(t, false)
			if reply := f.call(t, "/v1/device/support-archive/upload", raw); reply.Code != http.StatusOK {
				t.Fatal("first audited upload prerequisite", reply.Code)
			}
			wire, ciphertext, binding, _ := f.stored(t)
			f.at = f.api.Clock()
			if _, err := f.read(t, false, false); err != nil {
				t.Fatal("untampered audited read prerequisite", err)
			}
			query := `DELETE FROM catalog_audit WHERE action='support.archive.upload.accept' AND request_id=$1`
			if mode == "altered" {
				query = `UPDATE catalog_audit SET after_hash='' WHERE action='support.archive.upload.accept' AND request_id=$1`
			}
			// Explicit privileged corruption of this disposable fixture only.
			// Runtime roles have no corresponding UPDATE/DELETE capability.
			changed, err := fixtureOwner.Exec(query, f.id)
			if err != nil {
				t.Fatal(err)
			}
			if n, err := changed.RowsAffected(); err != nil || n != 1 {
				t.Fatal("expected one fixture audit mutation", n, err)
			}
			if _, err := f.read(t, false, false); err == nil {
				t.Fatal("read accepted missing first audit")
			}
			replay := f.call(t, "/v1/device/support-archive/upload", raw)
			if replay.Code != http.StatusForbidden {
				t.Fatal("replay adopted unaudited custody", replay.Code)
			}
			after, sealed, afterBinding, _ := f.stored(t)
			if !bytes.Equal(wire, after) || !bytes.Equal(ciphertext, sealed) || binding != afterBinding {
				t.Fatal("denied replay changed first custody")
			}
			var rows, audits int
			if err := fixtureOwner.QueryRow(`SELECT count(*) FROM managed_support_archive_receipts r
			 JOIN managed_support_archive_ciphertexts c USING(archive_id) JOIN managed_support_archive_upload_receipts w USING(archive_id)
			 WHERE r.command_id=$1`, f.id).Scan(&rows); err != nil || rows != 1 {
				t.Fatal("custody replaced on rejected replay", rows, err)
			}
			want := 0
			if mode == "altered" {
				want = 1
			}
			if err := fixtureOwner.QueryRow(`SELECT count(*) FROM catalog_audit WHERE action='support.archive.upload.accept' AND request_id=$1`, f.id).Scan(&audits); err != nil || audits != want {
				t.Fatal("replay rewrote acceptance audit", audits, err)
			}
		})
	}
}

func TestSupportArchiveDeviceStoreWithholdsPostCommitEpochFailure(t *testing.T) {
	for _, mode := range []string{"rotated", "unavailable-once"} {
		t.Run(mode, func(t *testing.T) {
			var current atomic.Int64
			var firstUnavailable atomic.Bool
			var command string
			head := func(ctx context.Context) (int64, error) {
				if current.Load() == 0 {
					return 1, nil
				}
				var count int
				if err := fixtureOwner.QueryRowContext(ctx, `SELECT count(*) FROM managed_support_archive_receipts WHERE command_id=$1`, command).Scan(&count); err != nil {
					return 0, err
				}
				if count > 0 {
					if mode == "rotated" {
						return current.Load() + 1, nil
					}
					if firstUnavailable.CompareAndSwap(false, true) {
						return 0, errors.New("synthetic unavailable head")
					}
				}
				return current.Load(), nil
			}
			f := newArchiveDeviceStoreFixture(t, head)
			command = f.id
			current.Store(f.f.head.Load())
			raw, _ := f.upload(t, false)
			reply := f.call(t, "/v1/device/support-archive/upload", raw)
			if reply.Code != http.StatusServiceUnavailable || bytes.Contains(reply.Body.Bytes(), []byte("uploadHash")) {
				t.Fatal("stale postcommit success exposed", reply.Code)
			}
			f.rows(t, 1)
			wire, _, _, _ := f.stored(t)
			if mode == "unavailable-once" {
				retry := f.call(t, "/v1/device/support-archive/upload", raw)
				if retry.Code != http.StatusOK || !bytes.Equal(wire, retry.Body.Bytes()) {
					t.Fatal("opaque committed upload lost exact retry", retry.Code)
				}
				f.rows(t, 1)
			}
		})
	}
}

func TestSupportArchiveDeviceStorePinsInstallAndRestrictsRole(t *testing.T) {
	f := newArchiveDeviceStoreFixture(t, nil)
	head := func(context.Context) (int64, error) { return f.f.head.Load(), nil }
	if f.api.InstallSupportArchive(head, f.issuer.configRoots, f.codec, time.Hour) == nil {
		t.Fatal("duplicate install replaced backend")
	}
	for _, mode := range []string{"nil-head", "nil-codec", "empty-codec", "short-retention", "long-retention", "fractional-retention", "same-roots", "malformed-root", "owner", "control"} {
		t.Run(mode, func(t *testing.T) {
			api := f.f.n.f.invitationAPI(t, f.f.n.deviceStore)
			api.Roots = f.issuer.policyRoots
			roots, codec, retention, epoch := f.issuer.configRoots, f.codec, time.Hour, supportstatusauthority.EpochHead(head)
			switch mode {
			case "nil-head":
				epoch = nil
			case "nil-codec":
				codec = nil
			case "empty-codec":
				codec = &supportarchive.CiphertextCodec{}
			case "short-retention":
				retention = 15*time.Minute - time.Millisecond
			case "long-retention":
				retention = 30*24*time.Hour + time.Millisecond
			case "fractional-retention":
				retention = time.Hour + time.Nanosecond
			case "same-roots":
				roots = api.Roots
			case "malformed-root":
				roots = map[string]*ecdsa.PublicKey{"synthetic-invalid": {}}
			case "owner", "control":
				copyStore := *api.Store
				if mode == "owner" {
					copyStore.DB = fixtureOwner
				} else {
					copyStore.DB = fixtureControl
				}
				api.Store = &copyStore
			}
			if api.InstallSupportArchive(epoch, roots, codec, retention) == nil {
				t.Fatal("invalid installation accepted", mode)
			}
			reply := httptest.NewRecorder()
			api.ServeHTTP(reply, httptest.NewRequest(http.MethodPost, "/v1/device/support-archive/offer", bytes.NewReader([]byte("{}"))))
			if reply.Code != http.StatusNotFound {
				t.Fatal("failed install activated route", reply.Code)
			}
		})
	}
	for _, db := range []*sql.DB{fixtureOwner, fixtureControl, fixtureSigner, fixtureSourceWorker} {
		args := append(f.args(t, f.at), []byte("{}"), []byte("{}"), bytes.Repeat([]byte{0}, 61), f.at.Add(time.Hour).UnixMilli())
		if _, err := db.Exec(`SELECT * FROM managed_support_archive_device_store($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`, args...); err == nil {
			t.Fatal("foreign role reached store")
		}
	}
	for _, query := range []string{`SELECT * FROM managed_support_archive_ciphertexts`, `SELECT * FROM managed_support_archive_upload_receipts`, `DELETE FROM managed_support_archive_receipts`, `INSERT INTO managed_support_archive_ciphertexts SELECT * FROM managed_support_archive_ciphertexts`} {
		if _, err := fixtureDevice.Exec(query); err == nil {
			t.Fatal("direct runtime custody grant")
		}
	}
	// Mutating both caller maps and their public coordinates after installation
	// must not replace the pinned verification roots or the internal codec.
	for _, root := range f.issuer.configRoots {
		root.X.SetInt64(0)
	}
	for _, root := range f.api.Roots {
		root.Y.SetInt64(0)
	}
	clear(f.issuer.configRoots)
	clear(f.api.Roots)
	*f.codec = supportarchive.CiphertextCodec{}
	raw, _ := f.upload(t, false)
	reply := f.call(t, "/v1/device/support-archive/upload", raw)
	if reply.Code != http.StatusOK {
		t.Fatal("caller mutation changed installed trust", reply.Code)
	}
	f.rows(t, 1)
}
