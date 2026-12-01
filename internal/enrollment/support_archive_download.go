package enrollment

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"database/sql"
	"net/url"
	"regexp"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/nd4y/syn443-control-plane/internal/supportarchive"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusauthority"
)

// This is a protected read boundary, not an installed HTTP handler. A future
// dedicated POST adapter must bound its body and use exactly this proof URI.
const SupportArchiveDownloadPath = "/v1/admin/support-archive/download"
const archiveDownloadBudget = 5 * time.Second

var archiveDownloadRequestID = regexp.MustCompile(`^[A-Za-z0-9_-]{24,128}$`)

type archiveDownloadRequest struct {
	Version   int    `json:"version"`
	Action    string `json:"action"`
	RequestID string `json:"requestId"`
	Payload   struct {
		TargetDevice string `json:"targetDevice"`
		CommandID    string `json:"commandId"`
	} `json:"payload"`
}

// SupportArchiveDownloadBounds is a value snapshot. The callback receives the
// same verified ZIP only after the authorized-attempt audit committed. It must
// obey ctx/write deadlines, must not log or retain the borrowed bytes, and must
// not recursively access the locked archive. The buffer is cleared on return.
// An audit is not evidence of completed delivery to an operator/browser.
type SupportArchiveDownloadBounds struct {
	Bytes    int
	Deadline time.Time
}

type SupportArchiveDownloader struct {
	store       *Store
	verifier    Verifier
	origin, acr string
	device      supportArchiveSQLDevice
	codec       *supportarchive.CiphertextCodec
	clock       func() time.Time
	slots       chan struct{}
}

func (*SupportArchiveDownloader) String() string   { return "SupportArchiveDownloader([redacted])" }
func (*SupportArchiveDownloader) GoString() string { return "SupportArchiveDownloader([redacted])" }

// NewSupportArchiveDownloader requires an independently pinned Control OIDC
// verifier (issuer/audience/client), fresh-MFA ACR, and both existing archive
// trust domains. No owner connection, schema install or runtime wiring occurs.
func NewSupportArchiveDownloader(ctx context.Context, store *Store, verifier Verifier, origin, acr string,
	head supportstatusauthority.EpochHead, configRoots, policyRoots map[string]*ecdsa.PublicKey,
	codec *supportarchive.CiphertextCodec, clock func() time.Time) (*SupportArchiveDownloader, error) {
	u, err := url.Parse(origin)
	if ctx == nil || ctx.Err() != nil || store == nil || store.DB == nil || store.telemetryOnly || verifier == nil || clock == nil || head == nil ||
		err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.ForceQuery ||
		len(acr) < 1 || len(acr) > 128 {
		return nil, ErrDenied
	}
	config, roots, err := policy.CopySupportArchiveRoots(configRoots, policyRoots)
	if err != nil {
		return nil, ErrDenied
	}
	frozen, err := codec.Clone()
	if err != nil {
		return nil, ErrDenied
	}
	bounded, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if store.RuntimeRole(bounded, false) != nil || archiveDownloadRole(bounded, store.DB) != nil {
		return nil, ErrDenied
	}
	d := &SupportArchiveDownloader{store: store, verifier: verifier, origin: origin, acr: acr,
		device: supportArchiveSQLDevice{head: head, configRoots: config, policyRoots: roots}, codec: frozen, clock: clock, slots: make(chan struct{}, 2)}
	if _, err := d.device.currentEpoch(bounded); err != nil {
		return nil, ErrDenied
	}
	return d, nil
}

func archiveDownloadRole(ctx context.Context, db *sql.DB) error {
	var ok bool
	err := db.QueryRowContext(ctx, `SELECT
	 has_function_privilege(current_user,'public.managed_support_archive_download_open(text,text,text,text,text,bigint,bigint,bigint)','EXECUTE')
	 AND has_function_privilege(current_user,'public.managed_support_archive_download_audit(text,text,text,text,text,text,bigint,bigint,bigint,bigint,text,text)','EXECUTE')
	 AND has_function_privilege(current_user,'public.managed_support_archive_download_fence(text,text,text,text,bigint,bigint,bigint,bigint,bigint,text,text)','EXECUTE')
	 AND NOT has_function_privilege(current_user,'public.managed_support_archive_download_lock(text,text,text,bigint,bigint,bigint)','EXECUTE')
	 AND NOT has_function_privilege(current_user,'public.managed_support_archive_device_scope(text,text,text,text,bigint,bigint,bigint)','EXECUTE')
	 AND NOT has_function_privilege(current_user,'public.managed_support_archive_device_lock(text,text,text,text,text,bigint,bigint,bigint)','EXECUTE')
	 AND NOT has_function_privilege(current_user,'public.managed_support_archive_control_authority(text,text,bigint,bigint)','EXECUTE')
	 AND NOT has_function_privilege(current_user,'public.managed_support_status_device_session(text,text,text,text,bigint,bigint)','EXECUTE')
	 AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_tables t WHERE t.schemaname='public'
	  AND (t.tablename LIKE 'managed_support_archive_%' OR t.tablename IN ('catalog_acl','catalog_proofs','catalog_audit'))
	  AND (has_table_privilege(current_user,format('public.%I',t.tablename),'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
	   OR has_any_column_privilege(current_user,format('public.%I',t.tablename),'SELECT,INSERT,UPDATE,REFERENCES')))
	 AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_sequences s WHERE s.schemaname='public'
	  AND (s.sequencename LIKE 'managed_support_archive_%' OR s.sequencename='catalog_audit_id_seq')
	  AND has_sequence_privilege(current_user,format('public.%I',s.sequencename),'USAGE,SELECT,UPDATE'))`).Scan(&ok)
	if err != nil || !ok {
		return ErrDenied
	}
	return nil
}

// Download verifies an exact canonical private request. Both SQL transactions
// use the existing restricted identity role. The first consumes fresh DPoP and
// durably audits the verified bytes; the second reacquires current read authority
// and custody locks. An intervening revoke can leave a durable attempt with no
// callback. No successful read renews upload authority, storage or any grant.
func (d *SupportArchiveDownloader) Download(ctx context.Context, token, compact string, raw []byte,
	release func(context.Context, []byte, SupportArchiveDownloadBounds) error) error {
	if d == nil || ctx == nil || ctx.Err() != nil || release == nil || len(raw) < 2 || len(raw) > 1024 || len(token) < 24 || len(token) > 16384 || len(compact) > 16384 {
		return ErrDenied
	}
	select {
	case d.slots <- struct{}{}:
		defer func() { <-d.slots }()
	default:
		return ErrUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, archiveDownloadBudget)
	defer cancel()
	first := d.clock()
	started := time.Now()
	if first.Before(time.UnixMilli(1)) || first.After(time.UnixMilli(supportstatus.MaxInteger-5000)) {
		return ErrDenied
	}
	current := func() time.Time {
		a, b := first.Add(time.Since(started)), d.clock()
		if b.After(a) {
			return b
		}
		return a
	}
	floor, err := d.store.Now(ctx, first)
	if err != nil || floor.Unix() != first.Unix() {
		return ErrDenied
	}
	input := bytes.Clone(raw)
	defer clear(input)
	canonical, err := policy.Canonical(input)
	var request archiveDownloadRequest
	if err != nil || !bytes.Equal(input, canonical) || identity.Decode(input, &request, true) != nil || request.Version != 1 || request.Action != "support.archive.download" ||
		!archiveDownloadRequestID.MatchString(request.RequestID) || !idPattern.MatchString(request.Payload.TargetDevice) || !overlayDigest(request.Payload.CommandID) {
		return ErrDenied
	}
	p, err := d.verifier.Verify(ctx, token, current())
	if err != nil || !p.HasScope("syn443.control") || p.Issuer == "" || p.Subject == "" || p.Expires < 1 || p.Expires > supportstatus.MaxInteger/1000 || p.AuthTime > supportstatus.MaxInteger/1000 {
		return ErrDenied
	}
	mfa := p.MFAUntil(d.acr, current())
	until := min(first.Add(archiveDownloadBudget).UnixMilli(), p.Expires*1000, mfa*1000)
	if mfa < 1 || current().UnixMilli() >= until {
		return ErrDenied
	}
	proof, err := identity.VerifyProof(compact, identity.ProofContext{Method: "POST", URI: d.origin + SupportArchiveDownloadPath, Token: token, BodyHash: identity.Hash(input), Now: current()})
	if err != nil || proof.Thumbprint != p.Thumbprint {
		return ErrDenied
	}
	actor := identity.Hash([]byte(p.Issuer + "\x00" + p.Subject))
	epoch, err := d.device.currentEpoch(ctx)
	if err != nil {
		return ErrDenied
	}
	tx, err := d.store.DB.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return ErrUnavailable
	}
	defer tx.Rollback()
	var stored archiveDownloadStored
	err = stored.scan(tx.QueryRowContext(ctx, `SELECT * FROM public.managed_support_archive_download_open($1,$2,$3,$4,$5,$6,$7,$8)`, actor, proof.Thumbprint, proof.Claims.Jti, request.Payload.TargetDevice, request.Payload.CommandID, epoch, current().UnixMilli(), until))
	defer stored.clear()
	if err != nil {
		return supportStatusDeviceSQLError(err)
	}
	until = min(until, stored.until)
	plain, err := d.open(stored, request, epoch, current())
	if err != nil {
		return ErrDenied
	}
	defer clear(plain)
	wireHash := identity.Hash(stored.wire)
	var auditID int64
	if err = tx.QueryRowContext(ctx, `SELECT public.managed_support_archive_download_audit($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`, actor, proof.Thumbprint, proof.Claims.Jti, request.RequestID, request.Payload.TargetDevice, request.Payload.CommandID, epoch, current().UnixMilli(), until, stored.readerXID, stored.cipherHash, wireHash).Scan(&auditID); err != nil || auditID <= 0 {
		return ErrUnavailable
	}
	fence := func(tx *sql.Tx) error {
		if ctx.Err() != nil || current().UnixMilli() >= until || d.device.epoch(ctx, epoch) != nil {
			return ErrUnavailable
		}
		var bound int64
		err := tx.QueryRowContext(ctx, `SELECT public.managed_support_archive_download_fence($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`, actor, request.RequestID, request.Payload.TargetDevice, request.Payload.CommandID, epoch, current().UnixMilli(), until, auditID, stored.readerXID, stored.cipherHash, wireHash).Scan(&bound)
		if err != nil || bound < 1 || bound > until {
			return ErrUnavailable
		}
		until = bound
		if ctx.Err() != nil || current().UnixMilli() >= until || d.device.epoch(ctx, epoch) != nil {
			return ErrUnavailable
		}
		return nil
	}
	if fence(tx) != nil {
		return ErrUnavailable
	}
	if tx.Commit() != nil {
		return ErrUnavailable
	}
	// A committed attempt never authorizes late projection. Fresh SQL authority
	// includes the original request incarnation and the exact first upload audit.
	read, err := d.store.DB.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return ErrUnavailable
	}
	defer read.Rollback()
	if fence(read) != nil {
		return ErrUnavailable
	}
	remaining := time.UnixMilli(until).Sub(current())
	if remaining <= 0 {
		return ErrUnavailable
	}
	delivery, stop := context.WithTimeout(ctx, remaining)
	defer stop()
	if d.device.epoch(delivery, epoch) != nil || current().UnixMilli() >= until {
		return ErrUnavailable
	}
	err = release(delivery, plain, SupportArchiveDownloadBounds{Bytes: len(plain), Deadline: time.UnixMilli(until)})
	if err != nil || delivery.Err() != nil || current().UnixMilli() >= until || d.device.epoch(delivery, epoch) != nil {
		return ErrUnavailable
	}
	return nil
}

type archiveDownloadStored struct {
	readerXID                                                                                             int64
	command, approval, permit, wire, confirmation, sealed                                                 []byte
	requestHash, approvalHash, permitHash, requester, archiveID, zipHash, manifestHash, cipherHash, keyID string
	approved, approvalUntil, issued, permitUntil, incarnation, accepted, retention, until                 int64
	size                                                                                                  int
}

func (s *archiveDownloadStored) clear() {
	clear(s.command)
	clear(s.approval)
	clear(s.permit)
	clear(s.wire)
	clear(s.confirmation)
	clear(s.sealed)
}
func (s *archiveDownloadStored) scan(row *sql.Row) error {
	return row.Scan(&s.command, &s.requestHash, &s.approval, &s.approvalHash, &s.approved, &s.approvalUntil, &s.permit, &s.permitHash, &s.issued, &s.permitUntil,
		&s.requester, &s.incarnation, &s.wire, &s.confirmation, &s.archiveID, &s.accepted, &s.retention, &s.zipHash, &s.manifestHash, &s.cipherHash, &s.size, &s.keyID, &s.sealed, &s.until, &s.readerXID)
}
func (d *SupportArchiveDownloader) open(s archiveDownloadStored, r archiveDownloadRequest, epoch int64, now time.Time) ([]byte, error) {
	c, err := supportarchive.DecodeCommand(s.command)
	hash, e := supportarchive.CommandHash(c)
	if err != nil || e != nil || hash != s.requestHash || identity.Hash(s.command) != hash || c.CommandID != r.Payload.CommandID || c.TargetDevice != r.Payload.TargetDevice || c.SecurityEpoch != epoch ||
		s.approvalHash != identity.Hash(s.approval) || s.permitHash != identity.Hash(s.permit) || len(s.approval) > supportarchive.MaxSignedBytes || len(s.permit) > supportarchive.MaxSignedBytes ||
		s.accepted < s.issued || s.accepted >= s.permitUntil || s.accepted > now.UnixMilli() || s.retention < c.ExpiresAtMs || s.retention <= now.UnixMilli() || s.until <= now.UnixMilli() ||
		s.archiveID != identity.Hash([]byte("syn443/support-archive/receipt/v1\x00"+c.CommandID)) {
		return nil, ErrDenied
	}
	// Original bounds are trusted immutable storage, checked at first acceptance.
	// Current authority is independently locked by SQL and never substitutes for
	// the historical upload lease or the original signer trust roots.
	op := supportarchive.OperatorBinding{RequesterHash: s.requester, GrantIncarnation: s.incarnation, UntilMs: s.approvalUntil}
	live := supportarchive.LiveBinding{TargetDevice: c.TargetDevice, KeyThumbprint: c.KeyThumbprint, AuthorizationBinding: c.AuthorizationBinding, SecurityEpoch: c.SecurityEpoch, RevocationFloor: c.RevocationFloor, UntilMs: s.approvalUntil}
	at := time.UnixMilli(s.accepted)
	a, err := policy.VerifySupportArchiveApproval(string(s.approval), c, op, d.device.configRoots, at)
	p, pe := policy.VerifySupportArchivePermit(string(s.permit), string(s.approval), c, live, op, d.device.configRoots, d.device.policyRoots, at)
	confirm, ce := supportarchive.DecodeDeviceConfirmation(s.confirmation)
	receipt, re := supportarchive.DecodeUploadReceipt(s.wire)
	if err != nil || pe != nil || ce != nil || re != nil || a.ApprovedAtMs != s.approved || a.ExpiresAtMs != s.approvalUntil || p.Claims.IssuedAtMs != s.issued || p.Claims.ExpiresAtMs != s.permitUntil ||
		supportarchive.ValidateConfirmationForCommand(confirm, p.Claims, a, c, live, op, s.permitHash, s.accepted) != nil ||
		receipt.AcceptedAtMs != s.accepted || receipt.CommandID != c.CommandID || receipt.RequestHash != hash || confirm.ArchiveBytes != s.size || confirm.ZIPSHA256 != s.zipHash || confirm.ManifestSHA256 != s.manifestHash {
		return nil, ErrDenied
	}
	return d.codec.OpenConfirmedStored(s.sealed, s.confirmation, s.wire, supportarchive.CiphertextBinding{CommandID: c.CommandID, TargetDevice: c.TargetDevice, KeyThumbprint: c.KeyThumbprint, ApprovedSHA256: s.zipHash, ExpiresAtMs: s.retention}, s.manifestHash, now)
}
