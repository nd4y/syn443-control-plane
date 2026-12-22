package enrollment

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"hash/crc32"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/nd4y/syn443-control-plane/internal/supportarchive"
)

func TestSupportArchiveUploadRequiresExactClosedHTTPBodyAndStaysDisabledByDefault(t *testing.T) {
	data := bytes.Repeat([]byte{1}, archiveMinBody)
	request := func() *http.Request {
		r := httptest.NewRequest(http.MethodPost, supportArchiveUploadPath, bytes.NewReader(data))
		r.Header.Set("Content-Type", archiveMediaType)
		return r
	}
	rr := httptest.NewRecorder()
	(&API{}).ServeHTTP(rr, request())
	if rr.Code != http.StatusNotFound || rr.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("default API exposed archive upload")
	}
	if got, ok := readArchiveDeviceBody(httptest.NewRecorder(), request()); !ok || !bytes.Equal(data, got) {
		t.Fatal("bounded request lost exact body")
	}
	for name, edit := range map[string]struct {
		change func(*http.Request)
		status int
	}{
		"wrong type":        {func(r *http.Request) { r.Header.Set("Content-Type", "application/json") }, 400},
		"duplicate type":    {func(r *http.Request) { r.Header.Add("Content-Type", archiveMediaType) }, 400},
		"type parameter":    {func(r *http.Request) { r.Header.Set("Content-Type", archiveMediaType+"; charset=utf-8") }, 400},
		"content encoding":  {func(r *http.Request) { r.Header.Set("Content-Encoding", "identity") }, 400},
		"origin header":     {func(r *http.Request) { r.Header.Set("Origin", "") }, 400},
		"transfer encoding": {func(r *http.Request) { r.TransferEncoding = []string{"chunked"} }, 400},
		"unknown length":    {func(r *http.Request) { r.ContentLength = -1 }, 400},
		"over budget":       {func(r *http.Request) { r.ContentLength = supportarchive.MaxUploadBytes + 1 }, 413},
		"short body":        {func(r *http.Request) { r.ContentLength++ }, 400},
	} {
		t.Run(name, func(t *testing.T) {
			r, w := request(), httptest.NewRecorder()
			edit.change(r)
			if got, ok := readArchiveDeviceBody(w, r); ok || got != nil || w.Code != edit.status || w.Body.String() != `{"code":"invalid_support_archive"}` {
				t.Fatal("closed body error did not fail opaquely")
			}
		})
	}
	long := httptest.NewRequest(http.MethodPost, supportArchiveUploadPath, bytes.NewReader(append(bytes.Clone(data), 2)))
	long.Header.Set("Content-Type", archiveMediaType)
	long.ContentLength--
	if got, ok := readArchiveDeviceBody(httptest.NewRecorder(), long); ok || got != nil {
		t.Fatal("allowed a byte following the declared body")
	}
}

type archiveUploadBackendFixture struct {
	stored    *archiveStoredUpload
	authority archiveUploadAuthority
	session   archiveSessionState
	checks    int
	denyEpoch bool
	noOffer   bool
}

func (b *archiveUploadBackendFixture) sessionAuthority(context.Context, *sql.Tx, DeviceAuthority, time.Time) (archiveSessionState, error) {
	return b.session, nil
}

func (b *archiveUploadBackendFixture) offer(_ context.Context, _ *sql.Tx, _ DeviceAuthority, _ time.Time) (*archiveUploadAuthority, error) {
	if b.noOffer {
		return nil, nil
	}
	a := b.authority
	return &a, nil
}

func (b *archiveUploadBackendFixture) load(_ context.Context, _ *sql.Tx, _ DeviceAuthority, _ string, _ time.Time) (archiveUploadAuthority, error) {
	a := b.authority
	if b.stored != nil {
		a.firstReceipt = &b.stored.receipt
	}
	return a, nil
}
func (b *archiveUploadBackendFixture) store(_ context.Context, _ *sql.Tx, _ DeviceAuthority, row archiveStoredUpload) error {
	if b.stored != nil {
		return ErrConflict
	}
	row.confirmation = bytes.Clone(row.confirmation)
	row.ciphertext = bytes.Clone(row.ciphertext)
	b.stored = &row
	return nil
}
func (b *archiveUploadBackendFixture) epoch(_ context.Context, value int64) error {
	b.checks++
	if b.denyEpoch || value != b.authority.command.SecurityEpoch {
		return ErrDenied
	}
	return nil
}

type archiveUploadFixture struct {
	backend     *archiveUploadBackendFixture
	service     *supportArchiveDevice
	device      DeviceAuthority
	policyRoots map[string]*ecdsa.PublicKey
	now         time.Time
}

func newArchiveUploadFixture(t *testing.T) archiveUploadFixture {
	t.Helper()
	key := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	config, signer := key(), key()
	configRoots := map[string]*ecdsa.PublicKey{"fixture-config": &config.PublicKey}
	policyRoots := map[string]*ecdsa.PublicKey{"fixture-policy": &signer.PublicKey}
	now := time.UnixMilli(1800000000123)
	grant := identity.Hash([]byte("synthetic account grant"))
	thumbprint := identity.Hash([]byte("synthetic device key"))
	c := supportarchive.Command{SchemaVersion: 1, Action: supportarchive.UploadAction, CommandID: identity.Hash([]byte("synthetic upload command")),
		TargetDevice: "synthetic-fixture-device", KeyThumbprint: thumbprint, AuthorizationBinding: identity.Hash([]byte(thumbprint + "\x00" + grant)),
		SecurityEpoch: 2, RevocationFloor: 1, RequestedAtMs: now.UnixMilli(), ExpiresAtMs: now.Add(time.Minute).UnixMilli()}
	a := archiveUploadAuthority{command: c, retentionEnd: now.Add(time.Hour).UnixMilli(),
		operator: supportarchive.OperatorBinding{RequesterHash: identity.Hash([]byte("synthetic operator")), GrantIncarnation: 3, UntilMs: now.Add(time.Minute).UnixMilli()},
		live: supportarchive.LiveBinding{TargetDevice: c.TargetDevice, KeyThumbprint: thumbprint, AuthorizationBinding: c.AuthorizationBinding,
			SecurityEpoch: c.SecurityEpoch, RevocationFloor: c.RevocationFloor, UntilMs: now.Add(time.Minute).UnixMilli()}}
	var err error
	a.approval, err = policy.IssueSupportArchiveApproval(c, a.operator, "fixture-config", config, now)
	if err != nil {
		t.Fatal(err)
	}
	a.permit, err = policy.IssueSupportArchivePermit(c, a.approval, configRoots, "fixture-policy", signer, a.live, a.operator, now)
	if err != nil {
		t.Fatal(err)
	}
	codec, err := supportarchive.NewCiphertextCodec("fixture-archive", bytes.Repeat([]byte{4}, 32))
	if err != nil {
		t.Fatal(err)
	}
	backend := &archiveUploadBackendFixture{authority: a}
	device := DeviceAuthority{GrantHash: grant, AccountUntilMs: now.Add(time.Hour).UnixMilli(),
		Binding: Binding{Device: c.TargetDevice, Jkt: thumbprint, AccessUntil: now.Add(time.Hour).Unix(), RefreshUntil: now.Add(time.Hour).Unix()}}
	return archiveUploadFixture{backend, &supportArchiveDevice{backend: backend, codec: codec, configRoots: configRoots}, device, policyRoots, now}
}

func uploadFixtureHash(raw []byte) string {
	value := sha256.Sum256(raw)
	return hex.EncodeToString(value[:])
}

func (f archiveUploadFixture) upload(t *testing.T, alternate bool) ([]byte, supportarchive.UploadParts) {
	t.Helper()
	health := []byte(`{"schemaVersion":1,"phase":"Off","reason":"user_stop"}`)
	var rows []map[string]any
	for _, name := range []string{"versions.json", "capabilities.json", "effective-config.json", "health.json", "events.jsonl", "checks.json", "overlay.json", "crashes.json", "native-stacks.json"} {
		row := map[string]any{"name": name, "state": "missing", "reason": "unavailable", "bytes": 0, "sha256": nil}
		if name == "health.json" {
			row["state"], row["reason"], row["bytes"], row["sha256"] = "available", "projection_only", len(health), uploadFixtureHash(health)
		}
		rows = append(rows, row)
	}
	manifest, err := json.Marshal(map[string]any{"schemaVersion": 1, "product": "SYN443", "complete": false, "components": rows})
	if err != nil {
		t.Fatal(err)
	}
	if alternate {
		manifest = append(manifest, '\n')
	}
	var archive bytes.Buffer
	zw := zip.NewWriter(&archive)
	for i, part := range [][]byte{health, manifest} {
		name := []string{"health.json", "manifest.json"}[i]
		size := uint64(len(part))
		writer, err := zw.CreateRaw(&zip.FileHeader{Name: name, Flags: 0x800, ReaderVersion: 20, Method: zip.Store,
			CRC32: crc32.ChecksumIEEE(part), CompressedSize64: size, UncompressedSize64: size})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := writer.Write(part); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	a := f.backend.authority
	requestHash, err := supportarchive.CommandHash(a.command)
	if err != nil {
		t.Fatal(err)
	}
	confirmation := supportarchive.DeviceConfirmation{SchemaVersion: 1, Action: supportarchive.UploadAction, Decision: "approved",
		CommandID: a.command.CommandID, RequestHash: requestHash, PermitHash: identity.Hash([]byte(a.permit)),
		ZIPSHA256: uploadFixtureHash(archive.Bytes()), ManifestSHA256: uploadFixtureHash(manifest), ArchiveBytes: archive.Len()}
	material, err := supportStatusCanonical(confirmation, supportarchive.MaxDocumentBytes)
	if err != nil {
		t.Fatal(err)
	}
	var body bytes.Buffer
	if err := supportarchive.WriteUpload(&body, material, manifest, archive.Bytes()); err != nil {
		t.Fatal(err)
	}
	parts, err := supportarchive.ParseUpload(body.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	return body.Bytes(), parts
}

func TestSupportArchiveUploadSealsOnceAndReturnsImmutableReceipt(t *testing.T) {
	f := newArchiveUploadFixture(t)
	body, parts := f.upload(t, false)
	ctx := context.Background()
	current := func() time.Time { return f.now }
	first, err := f.service.accept(ctx, nil, f.device, body, parts, f.policyRoots, current)
	if err != nil || f.backend.stored == nil {
		t.Fatal("first valid archive failed", err)
	}
	stored := f.backend.stored
	opened, err := f.service.codec.OpenStored(stored.ciphertext, stored.manifestSHA256, stored.binding, f.now)
	if err != nil || !bytes.Equal(opened, parts.Archive) {
		t.Fatal("sealed bytes did not match original archive", err)
	}
	clear(opened)
	receipt, err := supportarchive.DecodeUploadReceipt(first.body)
	if err != nil || receipt.UploadHash != identity.Hash(body) || receipt.AcceptedAtMs != f.now.UnixMilli() {
		t.Fatal("invalid first receipt", err)
	}
	later := func() time.Time { return f.now.Add(time.Second) }
	retry, err := f.service.accept(ctx, nil, f.device, body, parts, f.policyRoots, later)
	if err != nil || !bytes.Equal(retry.body, first.body) || stored != f.backend.stored {
		t.Fatal("exact retry replaced first bytes", err)
	}
	changed, changedParts := f.upload(t, true)
	if _, err := f.service.accept(ctx, nil, f.device, changed, changedParts, f.policyRoots, later); err != ErrConflict {
		t.Fatal("a different valid upload replaced the first receipt", err)
	}
	if bytes.Contains(first.body, []byte(f.device.Binding.Device)) || bytes.Contains(first.body, parts.Manifest) || f.backend.checks != 2 {
		t.Fatal("private metadata crossed response or precommit fence was not checked")
	}
}

func TestSupportArchiveUploadRejectsForeignOrExpiredAuthorityBeforeStorage(t *testing.T) {
	f := newArchiveUploadFixture(t)
	body, parts := f.upload(t, false)
	ctx := context.Background()
	current := func() time.Time { return f.now }
	foreign := f.device
	foreign.Binding.Jkt = identity.Hash([]byte("synthetic different key"))
	if _, err := f.service.accept(ctx, nil, foreign, body, parts, f.policyRoots, current); err != ErrDenied || f.backend.stored != nil {
		t.Fatal("foreign device was admitted", err)
	}
	expired := func() time.Time { return time.UnixMilli(f.backend.authority.command.ExpiresAtMs) }
	if _, err := f.service.accept(ctx, nil, f.device, body, parts, f.policyRoots, expired); err != ErrDenied || f.backend.stored != nil {
		t.Fatal("expiry was ignored", err)
	}
	retention := f.backend.authority.retentionEnd
	f.backend.authority.retentionEnd = f.backend.authority.command.ExpiresAtMs - 1
	if _, err := f.service.accept(ctx, nil, f.device, body, parts, f.policyRoots, current); err != ErrUnavailable || f.backend.stored != nil {
		t.Fatal("archive retention could end before the original replay window", err)
	}
	f.backend.authority.retentionEnd = retention
	f.backend.authority.operator.GrantIncarnation++
	if _, err := f.service.accept(ctx, nil, f.device, body, parts, f.policyRoots, current); err != ErrDenied || f.backend.stored != nil {
		t.Fatal("recreated grant accepted", err)
	}
}

func TestSupportArchiveSessionAuthorityRequiresExactCurrentSession(t *testing.T) {
	request := func(raw string) *http.Request {
		r := httptest.NewRequest(http.MethodPost, supportArchiveAuthorityPath, bytes.NewBufferString(raw))
		r.Header.Set("Content-Type", "application/json")
		return r
	}
	w := httptest.NewRecorder()
	(&API{}).ServeHTTP(w, request("{}"))
	if w.Code != http.StatusNotFound || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("default API exposed archive session authority")
	}
	for _, raw := range []string{"{}", "", "[]", "{ }", `{"deviceId":"another-device"}`} {
		body, ok := readArchiveDeviceBody(httptest.NewRecorder(), request(raw))
		if ok != (raw == "{}") || ok && string(body) != "{}" || !ok && body != nil {
			t.Fatal("authority request accepted a noncanonical selector")
		}
	}
	f := newArchiveUploadFixture(t)
	f.backend.noOffer = true
	f.device.Binding.Generation = 7
	f.device.Binding.RefreshUntil = f.now.Add(3 * time.Minute).Unix()
	state := archiveSessionState{epoch: 2, floor: 51, generation: 7, untilMs: f.device.Binding.RefreshUntil * 1000}
	f.backend.session = state
	read := func() (archiveUploadReply, error) {
		return f.service.sessionAuthority(t.Context(), nil, f.device, func() time.Time { return f.now })
	}
	got, err := read()
	if err != nil || got.epoch != state.epoch || got.untilMs != state.untilMs || len(got.body) == 0 ||
		bytes.Contains(got.body, []byte(f.device.GrantHash)) || bytes.Contains(got.body, []byte(f.backend.authority.permit)) {
		t.Fatal("independent session authority was unavailable or disclosed private data")
	}
	for _, invalid := range []archiveSessionState{
		{0, 51, 7, state.untilMs}, {2, 0, 7, state.untilMs}, {2, 51, 6, state.untilMs},
		{2, 51, 7, state.untilMs + 1}, {2, 51, 7, state.untilMs - 1},
	} {
		f.backend.session = invalid
		if reply, err := read(); err != ErrDenied || reply.body != nil {
			t.Fatal("unbound session projection returned")
		}
	}
	f.backend.session, f.backend.denyEpoch = state, true
	if reply, err := read(); err != ErrDenied || reply.body != nil {
		t.Fatal("stale epoch accepted before commit")
	}
	f.backend.denyEpoch = false
	f.now = time.UnixMilli(state.untilMs)
	if reply, err := read(); err != ErrDenied || reply.body != nil {
		t.Fatal("expired authority returned")
	}
}

func TestSupportArchiveOfferReturnsOnlyTheCurrentPortablePermit(t *testing.T) {
	for content, allow := range map[string]bool{"{}": true, "": false, "{ }": false, "[]": false, `{"force":true}`: false} {
		r := httptest.NewRequest(http.MethodPost, supportArchiveOfferPath, bytes.NewBufferString(content))
		r.Header.Set("Content-Type", "application/json")
		body, ok := readArchiveDeviceBody(httptest.NewRecorder(), r)
		if ok != allow || ok && string(body) != "{}" || !ok && body != nil {
			t.Fatal("offer query body was not closed to the empty canonical object")
		}
		clear(body)
	}
	f := newArchiveUploadFixture(t)
	current := func() time.Time { return f.now }
	ctx := context.Background()
	reply, err := f.service.offer(ctx, nil, f.device, f.policyRoots, current)
	var fields map[string]json.RawMessage
	if err != nil || json.Unmarshal(reply.body, &fields) != nil || len(fields) != 2 || fields["command"] == nil || fields["permit"] == nil {
		t.Fatal("offer is not the closed two-field document", err)
	}
	var permit string
	if json.Unmarshal(fields["permit"], &permit) != nil || permit != f.backend.authority.permit ||
		bytes.Contains(reply.body, []byte(f.backend.authority.approval)) || bytes.Contains(reply.body, []byte(f.backend.authority.operator.RequesterHash)) {
		t.Fatal("per-device projection leaked protected authority or replaced the first permit")
	}
	foreign := f.device
	foreign.Binding.Device = "synthetic-other-device"
	if got, err := f.service.offer(ctx, nil, foreign, f.policyRoots, current); err != ErrDenied || got.body != nil {
		t.Fatal("another device received an offer", err)
	}
	f.backend.denyEpoch = true
	if got, err := f.service.offer(ctx, nil, f.device, f.policyRoots, current); err != ErrDenied || got.body != nil {
		t.Fatal("a replaced epoch still returned an offer", err)
	}
	f.backend.denyEpoch, f.backend.noOffer = false, true
	if got, err := f.service.offer(ctx, nil, f.device, f.policyRoots, current); err != nil || got.body != nil || got.untilMs <= f.now.UnixMilli() {
		t.Fatal("no-offer response was not empty and bounded", err)
	}
}
