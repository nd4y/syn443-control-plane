package enrollment

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"database/sql"
	"io"
	"net/http"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/nd4y/syn443-control-plane/internal/supportarchive"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
)

const supportArchiveUploadPath = "/v1/device/support-archive/upload"
const supportArchiveOfferPath = "/v1/device/support-archive/offer"
const supportArchiveAuthorityPath = "/v1/device/support-archive/authority"
const archiveMediaType = "application/vnd.syn443.support-archive.v1"
const archiveMaxRetention = 30 * 24 * time.Hour
const archiveMinBody = supportarchive.UploadHeaderBytes + 1 + 1 + 22

// load locks the original archive command, grant incarnation, authority and
// first signature pair in the current restricted device transaction. store
// accepts only the authenticated ciphertext, bounded confirmation and closed
// receipt, and must commit them together with audit. epoch is the current
// external security head, checked on both sides of the transaction commit.
type supportArchiveUploadBackend interface {
	sessionAuthority(context.Context, *sql.Tx, DeviceAuthority, time.Time) (archiveSessionState, error)
	offer(context.Context, *sql.Tx, DeviceAuthority, time.Time) (*archiveUploadAuthority, error)
	load(context.Context, *sql.Tx, DeviceAuthority, string, time.Time) (archiveUploadAuthority, error)
	store(context.Context, *sql.Tx, DeviceAuthority, archiveStoredUpload) error
	epoch(context.Context, int64) error
}

// Independent session observation. It contains no archive command or operator grant.
type archiveSessionState struct {
	epoch, floor, generation, untilMs int64
}

type archiveUploadAuthority struct {
	command      supportarchive.Command
	approval     string
	permit       string
	operator     supportarchive.OperatorBinding
	live         supportarchive.LiveBinding
	retentionEnd int64
	firstReceipt *supportarchive.UploadReceipt
}

type archiveStoredUpload struct {
	receipt        supportarchive.UploadReceipt
	binding        supportarchive.CiphertextBinding
	manifestSHA256 string
	confirmation   []byte
	ciphertext     []byte
	observedAt     time.Time // Fresh trusted service clock, not receipt/client time.
}

func (archiveUploadAuthority) String() string   { return "ArchiveUploadAuthority([redacted])" }
func (archiveUploadAuthority) GoString() string { return "ArchiveUploadAuthority([redacted])" }
func (archiveStoredUpload) String() string      { return "ArchiveStoredUpload([redacted])" }
func (archiveStoredUpload) GoString() string    { return "ArchiveStoredUpload([redacted])" }

type supportArchiveDevice struct {
	backend     supportArchiveUploadBackend
	codec       *supportarchive.CiphertextCodec
	configRoots map[string]*ecdsa.PublicKey
	policyRoots map[string]*ecdsa.PublicKey
	admission   requestAdmission
}

func archiveBadRequest(w http.ResponseWriter, status int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(`{"code":"invalid_support_archive"}`))
}

// Only the upload action admits the binary body budget and media type.
// The enrollment HTTP server already bounds reads to ten seconds.
func readArchiveDeviceBody(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	media, lower, upper := archiveMediaType, int64(archiveMinBody), int64(supportarchive.MaxUploadBytes)
	emptyRequest := r.URL.Path == supportArchiveOfferPath || r.URL.Path == supportArchiveAuthorityPath
	if emptyRequest {
		media, lower, upper = "application/json", 2, 2
	}
	if len(r.Header.Values("Origin")) != 0 || len(r.Header.Values("Content-Encoding")) != 0 ||
		len(r.TransferEncoding) != 0 || len(r.Header.Values("Content-Type")) != 1 || r.Header.Get("Content-Type") != media ||
		r.Body == nil || r.ContentLength < lower {
		archiveBadRequest(w, http.StatusBadRequest)
		return nil, false
	}
	if r.ContentLength > upper {
		archiveBadRequest(w, http.StatusRequestEntityTooLarge)
		return nil, false
	}
	raw := make([]byte, int(r.ContentLength))
	if _, err := io.ReadFull(r.Body, raw); err != nil {
		clear(raw)
		archiveBadRequest(w, http.StatusBadRequest)
		return nil, false
	}
	var trailing [1]byte
	if count, err := r.Body.Read(trailing[:]); count != 0 || err != io.EOF {
		clear(raw)
		archiveBadRequest(w, http.StatusBadRequest)
		return nil, false
	}
	if emptyRequest && !bytes.Equal(raw, []byte("{}")) {
		clear(raw)
		archiveBadRequest(w, http.StatusBadRequest)
		return nil, false
	}
	return raw, true
}

type archiveUploadReply struct {
	body    []byte
	untilMs int64
	epoch   int64
}

func (a *API) serveSupportArchiveDevice(w http.ResponseWriter, r *http.Request) {
	svc := a.supportArchive
	if a.Store == nil || svc.backend == nil || svc.codec == nil || len(svc.configRoots) == 0 {
		http.NotFound(w, r)
		return
	}
	token, err := requestToken(r)
	if err != nil {
		failure(w, err)
		return
	}
	if !svc.admission.acquire(w, r, a.Clock(), "5") {
		return
	}
	defer func() { <-svc.admission.slots }()
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	wall, started := a.Clock(), time.Now()
	stored, err := a.Store.Now(ctx, wall)
	if err != nil || stored.Unix() != wall.Unix() {
		failure(w, ErrUnavailable)
		return
	}
	current := func() time.Time { return wall.UTC().Add(time.Since(started)) }
	w.Header().Set("Date", current().Format(http.TimeFormat))
	raw, ok := readArchiveDeviceBody(w, r)
	if !ok {
		return
	}
	defer clear(raw)
	proof, err := boundRequestProof(r, a.Origin+r.URL.Path, token, raw, current())
	if err != nil {
		failure(w, err)
		return
	}
	binding, err := a.Store.Lookup(ctx, token, false)
	if err != nil || !binding.Active || binding.Jkt != proof.Thumbprint {
		if err == nil {
			err = ErrDenied
		}
		failure(w, err)
		return
	}
	isUpload := r.URL.Path == supportArchiveUploadPath
	var parts supportarchive.UploadParts
	if isUpload {
		parts, err = supportarchive.ParseUpload(raw)
		if err != nil {
			archiveBadRequest(w, http.StatusBadRequest)
			return
		}
	}
	value, err := a.Store.WithDeviceSession(ctx, binding, token, proof, current(), func(ctx context.Context, tx *sql.Tx, device DeviceAuthority) (DeviceResult, error) {
		var reply archiveUploadReply
		var err error
		switch r.URL.Path {
		case supportArchiveUploadPath:
			reply, err = svc.accept(ctx, tx, device, raw, parts, svc.policyRoots, current)
		case supportArchiveOfferPath:
			reply, err = svc.offer(ctx, tx, device, svc.policyRoots, current)
		case supportArchiveAuthorityPath:
			reply, err = svc.sessionAuthority(ctx, tx, device, current)
		default:
			return DeviceResult{}, ErrDenied
		}
		return DeviceResult{Value: reply, UntilMs: reply.untilMs}, err
	})
	if err != nil {
		failure(w, err)
		return
	}
	reply, ok := value.(archiveUploadReply)
	if !ok || reply.epoch != 0 && svc.backend.epoch(ctx, reply.epoch) != nil || current().UnixMilli() >= reply.untilMs {
		failure(w, ErrUnavailable)
		return
	}
	if reply.body == nil {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(reply.body)
}

func (s *supportArchiveDevice) sessionAuthority(ctx context.Context, tx *sql.Tx, device DeviceAuthority, current func() time.Time) (archiveUploadReply, error) {
	state, err := s.backend.sessionAuthority(ctx, tx, device, current())
	if err != nil {
		return archiveUploadReply{}, err
	}
	b := device.Binding
	if state.epoch < 1 || state.epoch > supportstatus.MaxInteger || state.floor < 1 || state.floor > supportstatus.MaxInteger ||
		state.generation < 0 || state.generation > supportstatus.MaxInteger || state.generation != b.Generation ||
		state.untilMs != min(device.AccountUntilMs, b.AccessUntil*1000, b.RefreshUntil*1000) || state.untilMs > supportstatus.MaxInteger ||
		s.backend.epoch(ctx, state.epoch) != nil || current().UnixMilli() >= state.untilMs {
		return archiveUploadReply{}, ErrDenied
	}
	body, err := supportStatusCanonical(struct {
		SchemaVersion        int    `json:"schemaVersion"`
		DeviceID             string `json:"deviceId"`
		KeyThumbprint        string `json:"keyThumbprint"`
		AuthorizationBinding string `json:"authorizationBinding"`
		SecurityEpoch        int64  `json:"securityEpoch"`
		RevocationFloor      int64  `json:"revocationFloor"`
		SessionGeneration    int64  `json:"sessionGeneration"`
		UntilMs              int64  `json:"untilMs"`
	}{1, b.Device, b.Jkt, identity.Hash([]byte(b.Jkt + "\x00" + device.GrantHash)), state.epoch, state.floor, state.generation, state.untilMs}, 512)
	if err != nil {
		return archiveUploadReply{}, err
	}
	return archiveUploadReply{body: body, untilMs: state.untilMs, epoch: state.epoch}, nil
}

func (s *supportArchiveDevice) verify(a archiveUploadAuthority, device DeviceAuthority,
	policyRoots map[string]*ecdsa.PublicKey, current time.Time) (policy.VerifiedSupportArchivePermit, error) {
	if a.live.TargetDevice != device.Binding.Device || a.live.KeyThumbprint != device.Binding.Jkt ||
		a.live.AuthorizationBinding != identity.Hash([]byte(device.Binding.Jkt+"\x00"+device.GrantHash)) {
		return policy.VerifiedSupportArchivePermit{}, ErrDenied
	}
	return policy.VerifySupportArchivePermit(a.permit, a.approval, a.command, a.live, a.operator, s.configRoots, policyRoots, current)
}

func (s *supportArchiveDevice) offer(ctx context.Context, tx *sql.Tx, device DeviceAuthority,
	roots map[string]*ecdsa.PublicKey, current func() time.Time) (archiveUploadReply, error) {
	value, err := s.backend.offer(ctx, tx, device, current())
	if err != nil {
		return archiveUploadReply{}, err
	}
	until := min(device.AccountUntilMs, device.Binding.AccessUntil*1000, device.Binding.RefreshUntil*1000)
	if value == nil {
		return archiveUploadReply{untilMs: until}, nil
	}
	verified, err := s.verify(*value, device, roots, current())
	if err != nil || value.firstReceipt != nil {
		return archiveUploadReply{}, ErrDenied
	}
	until = min(until, verified.Claims.ExpiresAtMs)
	if s.backend.epoch(ctx, value.command.SecurityEpoch) != nil || current().UnixMilli() >= until {
		return archiveUploadReply{}, ErrDenied
	}
	offer := struct {
		Command supportarchive.Command `json:"command"`
		Permit  string                 `json:"permit"`
	}{value.command, value.permit}
	body, err := supportStatusCanonical(offer, 4096)
	if err != nil {
		return archiveUploadReply{}, ErrUnavailable
	}
	return archiveUploadReply{body: body, untilMs: until, epoch: value.command.SecurityEpoch}, nil
}

func (s *supportArchiveDevice) accept(ctx context.Context, tx *sql.Tx, device DeviceAuthority, raw []byte,
	parts supportarchive.UploadParts, policyRoots map[string]*ecdsa.PublicKey, current func() time.Time) (archiveUploadReply, error) {
	zero := archiveUploadReply{}
	input := parts.Confirmation
	a, err := s.backend.load(ctx, tx, device, input.CommandID, current())
	if err != nil {
		return zero, err
	}
	verified, err := s.verify(a, device, policyRoots, current())
	if err != nil || input.CommandID != a.command.CommandID || input.RequestHash != verified.Claims.RequestHash || input.PermitHash != verified.PermitHash {
		return zero, ErrDenied
	}
	if a.retentionEnd < a.command.ExpiresAtMs {
		return zero, ErrUnavailable
	}
	until := min(device.AccountUntilMs, device.Binding.AccessUntil*1000, device.Binding.RefreshUntil*1000, verified.Claims.ExpiresAtMs, a.retentionEnd)
	if current().UnixMilli() >= until {
		return zero, ErrDenied
	}
	digest := identity.Hash(raw)
	var receipt supportarchive.UploadReceipt
	if a.firstReceipt != nil {
		receipt = *a.firstReceipt
		if receipt.UploadHash != digest {
			return zero, ErrConflict
		}
		if _, err := supportarchive.VerifyRemoteFrame(parts.Archive, input.ZIPSHA256, parts.Manifest); err != nil {
			return zero, ErrDenied
		}
	} else {
		at := current()
		if a.retentionEnd <= at.UnixMilli() || a.retentionEnd > at.Add(archiveMaxRetention).UnixMilli() {
			return zero, ErrUnavailable
		}
		binding := supportarchive.CiphertextBinding{CommandID: a.command.CommandID, TargetDevice: a.command.TargetDevice,
			KeyThumbprint: a.command.KeyThumbprint, ApprovedSHA256: input.ZIPSHA256, ExpiresAtMs: a.retentionEnd}
		ciphertext, err := s.codec.Seal(parts.Archive, parts.Manifest, binding, at)
		if err != nil {
			return zero, ErrDenied
		}
		defer clear(ciphertext)
		acceptedAt := current().UnixMilli()
		if acceptedAt >= until || acceptedAt >= a.retentionEnd {
			return zero, ErrDenied
		}
		receipt = supportarchive.UploadReceipt{SchemaVersion: 1, Action: supportarchive.UploadAction, State: supportarchive.UploadStored,
			CommandID: input.CommandID, RequestHash: input.RequestHash, UploadHash: digest, AcceptedAtMs: acceptedAt}
		if err := s.backend.store(ctx, tx, device, archiveStoredUpload{receipt: receipt, binding: binding,
			manifestSHA256: input.ManifestSHA256, confirmation: parts.ConfirmationBytes, ciphertext: ciphertext, observedAt: current()}); err != nil {
			return zero, err
		}
	}
	if supportarchive.ValidateUploadReceipt(receipt, raw, verified.Claims.IssuedAtMs, verified.Claims.ExpiresAtMs, current().UnixMilli()) != nil ||
		s.backend.epoch(ctx, a.command.SecurityEpoch) != nil || current().UnixMilli() >= until {
		return zero, ErrUnavailable
	}
	encoded, err := supportarchive.EncodeUploadReceipt(receipt)
	if err != nil {
		return zero, ErrUnavailable
	}
	return archiveUploadReply{body: encoded, untilMs: until, epoch: a.command.SecurityEpoch}, nil
}
