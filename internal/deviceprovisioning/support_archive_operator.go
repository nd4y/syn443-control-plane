package deviceprovisioning

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/catalog"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/nd4y/syn443-control-plane/internal/supportarchive"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
)

// ArchiveOperatorScope is the exact authenticated request passed to a
// restricted SQL backend. It never becomes an HTTP response.
type ArchiveOperatorScope struct {
	Actor, RequestID, Device, CommandID, PayloadHash, BodyHash  string
	TTLSeconds                                                  int
	AcceptedAtMs, ObservedAtMs, PrincipalUntilMs, SecurityEpoch int64
}

func (ArchiveOperatorScope) String() string   { return "ArchiveOperatorScope([redacted])" }
func (ArchiveOperatorScope) GoString() string { return "ArchiveOperatorScope([redacted])" }

type ArchiveOperatorView struct {
	SchemaVersion int    `json:"schemaVersion"`
	Action        string `json:"action"`
	TargetDevice  string `json:"targetDevice"`
	CommandID     string `json:"commandId"`
	State         string `json:"state"`
	RequestedAtMs int64  `json:"requestedAtMs"`
	ExpiresAtMs   int64  `json:"expiresAtMs"`
	untilMs       int64  // Private current authority cutoff, never a wire field.
}

func (ArchiveOperatorView) String() string   { return "ArchiveOperatorView([redacted])" }
func (ArchiveOperatorView) GoString() string { return "ArchiveOperatorView([redacted])" }

// ArchiveOperatorBackend holds the exact operator grant, device authority and
// per-device/command locks inside Control's restricted transaction. Request
// retains the first receipt and records exact audit. Revalidate checks the
// original incarnation and current device/epoch/floor immediately at commit.
// No backend is installed by default.
type ArchiveOperatorBackend interface {
	Request(context.Context, *sql.Tx, ArchiveOperatorScope, []byte) (ArchiveOperatorView, error)
	Revalidate(context.Context, *sql.Tx, ArchiveOperatorScope, time.Time) error
	Epoch(context.Context) (int64, error)
}

func verifyArchiveOperator(ctx context.Context, verifier invitation.Verifier, receipt invitation.Receipt,
	origin, acr string, now time.Time) (ArchiveOperatorScope, error) {
	return verifyArchiveAction(ctx, verifier, receipt, origin, acr, now, supportarchive.RequestGrant)
}

func verifyArchiveAction(ctx context.Context, verifier invitation.Verifier, receipt invitation.Receipt,
	origin, acr string, now time.Time, action string) (ArchiveOperatorScope, error) {
	zero := ArchiveOperatorScope{}
	var envelope invitation.Envelope
	if ctx == nil || ctx.Err() != nil || verifier == nil || len(receipt.Body) > maxSupportStatusOperatorBody ||
		identity.DecodeConfiguration(receipt.Body, &envelope) != nil || envelope.Version != 1 || envelope.Action != action ||
		!configurationRequestID.MatchString(envelope.RequestID) ||
		receipt.URI != origin+"/v1/control/action" || receipt.AcceptedAt < 1 || receipt.AcceptedAt > now.Unix() ||
		receipt.AcceptedAt <= now.Unix()-180 || receipt.AcceptedAt > supportstatus.MaxInteger/1000 ||
		len(receipt.Token) < 24 || len(receipt.Token) > 16384 {
		return zero, enrollment.ErrDenied
	}
	canonical, err := policy.Canonical(receipt.Body)
	if err != nil || !bytes.Equal(canonical, receipt.Body) {
		return zero, enrollment.ErrDenied
	}
	var device, commandID string
	var ttl int
	switch action {
	case supportarchive.RequestGrant:
		request, err := supportarchive.DecodeRequest(envelope.Payload)
		if err != nil {
			return zero, enrollment.ErrDenied
		}
		device, ttl = request.TargetDevice, request.TTLSeconds
	case supportarchive.GetGrant:
		query, err := supportarchive.DecodeGet(envelope.Payload)
		if err != nil {
			return zero, enrollment.ErrDenied
		}
		device, commandID = query.TargetDevice, query.CommandID
	default:
		return zero, enrollment.ErrDenied
	}
	actor, _, until, err := verifyConfigurationReceiptPrincipal(ctx, verifier, receipt, envelope, acr, now, true)
	if errors.Is(err, catalog.ErrReauthentication) {
		return zero, catalog.ErrReauthentication
	}
	if err != nil || !archiveAdmissionDigest(actor) || until <= now.Unix() || until > supportstatus.MaxInteger/1000 {
		return zero, enrollment.ErrDenied
	}
	if action == supportarchive.RequestGrant {
		commandID = archiveCommandID(actor, envelope.RequestID)
	}
	return ArchiveOperatorScope{Actor: actor, RequestID: envelope.RequestID, Device: device,
		CommandID: commandID, PayloadHash: identity.Hash(envelope.Payload),
		BodyHash: identity.Hash(receipt.Body), TTLSeconds: ttl,
		AcceptedAtMs: receipt.AcceptedAt * 1000, PrincipalUntilMs: until * 1000}, nil
}

func (v ArchiveOperatorView) valid(scope ArchiveOperatorScope, now int64) bool {
	return v.SchemaVersion == 1 && v.Action == supportarchive.UploadAction && v.TargetDevice == scope.Device &&
		v.CommandID == scope.CommandID && v.State == "pending" && v.RequestedAtMs > 0 && v.RequestedAtMs <= now &&
		v.ExpiresAtMs > now && v.ExpiresAtMs <= supportstatus.MaxInteger && v.ExpiresAtMs-v.RequestedAtMs == int64(scope.TTLSeconds)*1000 &&
		v.untilMs > now && v.untilMs <= min(scope.PrincipalUntilMs, v.ExpiresAtMs)
}

func (c *ConfigurationControl) requestArchive(ctx context.Context, receipt invitation.Receipt,
	current func() time.Time) (any, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	scope, err := verifyArchiveOperator(ctx, c.Verifier, receipt, c.Origin, c.AssuranceACR, current())
	if err != nil {
		return nil, err
	}
	original, err := json.Marshal(receipt)
	if err != nil {
		return nil, enrollment.ErrUnavailable
	}
	defer clear(original)
	sealed := c.Store.Seal(original, archiveAdmissionAAD(scope.CommandID))
	defer clear(sealed)
	before, err := c.SupportArchive.Epoch(ctx)
	if err != nil || before < 1 || before > supportstatus.MaxInteger {
		return nil, enrollment.ErrUnavailable
	}
	scope.SecurityEpoch = before
	scope.ObservedAtMs = current().UnixMilli()
	if scope.ObservedAtMs < scope.AcceptedAtMs || scope.ObservedAtMs >= scope.PrincipalUntilMs {
		return nil, enrollment.ErrDenied
	}
	tx, err := c.Store.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, enrollment.ErrUnavailable
	}
	defer tx.Rollback()
	view, err := c.SupportArchive.Request(ctx, tx, scope, sealed)
	if err != nil {
		if errors.Is(err, enrollment.ErrDenied) || errors.Is(err, enrollment.ErrConflict) {
			return nil, err
		}
		return nil, enrollment.ErrUnavailable
	}
	until := min(scope.PrincipalUntilMs, view.ExpiresAtMs, view.untilMs)
	at := current()
	if !view.valid(scope, at.UnixMilli()) || at.UnixMilli() >= until {
		return nil, enrollment.ErrDenied
	}
	if err := c.SupportArchive.Revalidate(ctx, tx, scope, at); err != nil {
		if errors.Is(err, enrollment.ErrDenied) || errors.Is(err, enrollment.ErrConflict) {
			return nil, err
		}
		return nil, enrollment.ErrUnavailable
	}
	if current().UnixMilli() >= until || ctx.Err() != nil {
		return nil, enrollment.ErrDenied
	}
	if tx.Commit() != nil {
		return nil, enrollment.ErrUnavailable
	}
	after, err := c.SupportArchive.Epoch(ctx)
	if err != nil || after != before || current().UnixMilli() >= until || ctx.Err() != nil {
		return nil, enrollment.ErrUnavailable
	}
	return view, nil
}
