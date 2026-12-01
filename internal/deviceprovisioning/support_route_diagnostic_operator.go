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
	"github.com/nd4y/syn443-control-plane/internal/supportdiagnostic/contract"
	"github.com/nd4y/syn443-control-plane/internal/supportdiagnosticstore"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
)

// RouteDiagnosticOperatorScope is the exact authenticated request passed to a
// restricted SQL backend. It never becomes an HTTP response.
type RouteDiagnosticOperatorScope struct {
	Actor, RequestID, Device, CommandID, PayloadHash, BodyHash  string
	TTLSeconds                                                  int
	RouteRef                                                    contract.RouteReference
	AcceptedAtMs, ObservedAtMs, PrincipalUntilMs, SecurityEpoch int64
}

func (RouteDiagnosticOperatorScope) String() string {
	return "RouteDiagnosticOperatorScope([redacted])"
}
func (RouteDiagnosticOperatorScope) GoString() string {
	return "RouteDiagnosticOperatorScope([redacted])"
}

type RouteDiagnosticOperatorView struct {
	SchemaVersion int    `json:"schemaVersion"`
	Action        string `json:"action"`
	TargetDevice  string `json:"targetDevice"`
	CommandID     string `json:"commandId"`
	State         string `json:"state"`
	RequestedAtMs int64  `json:"requestedAtMs"`
	ExpiresAtMs   int64  `json:"expiresAtMs"`
	untilMs       int64  // Private current authority cutoff, never a wire field.
}

func (RouteDiagnosticOperatorView) String() string { return "RouteDiagnosticOperatorView([redacted])" }
func (RouteDiagnosticOperatorView) GoString() string {
	return "RouteDiagnosticOperatorView([redacted])"
}

// RouteDiagnosticOperatorBackend holds the exact operator grant, device authority and
// per-device/command locks inside Control's restricted transaction. Request
// retains the first receipt and records exact audit. Revalidate checks the
// original incarnation and current device/epoch/floor immediately at commit.
// ObservedAtMs is one caller sample after this transaction's BEGIN; a fresh
// transaction requires a fresh scope copy. Revalidate's time advances locally
// and does not replace that SQL anchor or renew any original authority.
// No backend is installed by default.
type RouteDiagnosticOperatorBackend interface {
	Request(context.Context, *sql.Tx, RouteDiagnosticOperatorScope, []byte) (RouteDiagnosticOperatorView, error)
	Revalidate(context.Context, *sql.Tx, RouteDiagnosticOperatorScope, time.Time) error
	Epoch(context.Context) (int64, error)
}

func verifyRouteDiagnosticOperator(ctx context.Context, verifier invitation.Verifier, receipt invitation.Receipt,
	origin, acr string, now time.Time) (RouteDiagnosticOperatorScope, error) {
	zero := RouteDiagnosticOperatorScope{}
	var envelope invitation.Envelope
	if ctx == nil || ctx.Err() != nil || verifier == nil || len(receipt.Body) > maxSupportStatusOperatorBody ||
		identity.DecodeConfiguration(receipt.Body, &envelope) != nil || envelope.Version != 1 || envelope.Action != contract.RequestGrant ||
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
	request, err := contract.DecodeRequest(envelope.Payload)
	if err != nil {
		return zero, enrollment.ErrDenied
	}
	actor, _, until, err := verifyConfigurationReceiptPrincipal(ctx, verifier, receipt, envelope, acr, now, true)
	if errors.Is(err, catalog.ErrReauthentication) {
		return zero, catalog.ErrReauthentication
	}
	if err != nil || !routeDiagnosticDigest(actor) || until <= now.Unix() || until > supportstatus.MaxInteger/1000 {
		return zero, enrollment.ErrDenied
	}
	return RouteDiagnosticOperatorScope{Actor: actor, RequestID: envelope.RequestID, Device: request.TargetDevice,
		CommandID: routeDiagnosticCommandID(actor, envelope.RequestID), PayloadHash: identity.Hash(envelope.Payload),
		BodyHash: identity.Hash(receipt.Body), TTLSeconds: request.TTLSeconds, RouteRef: request.RouteRef,
		AcceptedAtMs: receipt.AcceptedAt * 1000, PrincipalUntilMs: until * 1000}, nil
}

func (v RouteDiagnosticOperatorView) valid(scope RouteDiagnosticOperatorScope, now int64) bool {
	return v.SchemaVersion == 1 && v.Action == contract.Action && v.TargetDevice == scope.Device &&
		v.CommandID == scope.CommandID && (v.State == "requested" || v.State == "completed" || v.State == "canceled") && v.RequestedAtMs > 0 && v.RequestedAtMs <= now &&
		v.ExpiresAtMs > now && v.ExpiresAtMs <= supportstatus.MaxInteger && v.ExpiresAtMs-v.RequestedAtMs == int64(scope.TTLSeconds)*1000 &&
		v.untilMs > now && v.untilMs <= min(scope.PrincipalUntilMs, v.ExpiresAtMs)
}

func (c *ConfigurationControl) requestRouteDiagnostic(ctx context.Context, receipt invitation.Receipt,
	current func() time.Time) (any, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	scope, err := verifyRouteDiagnosticOperator(ctx, c.Verifier, receipt, c.Origin, c.AssuranceACR, current())
	if err != nil {
		return nil, err
	}
	original, err := json.Marshal(receipt)
	if err != nil {
		return nil, enrollment.ErrUnavailable
	}
	defer clear(original)
	sealed := c.Store.Seal(original, routeDiagnosticAdmissionAAD(scope.CommandID))
	defer clear(sealed)
	before, err := c.SupportRouteDiagnostic.Epoch(ctx)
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
	// One anchor per actual SQL transaction; Request and precommit Revalidate
	// must not advance it independently. Their local clocks still advance.
	scope.ObservedAtMs = current().UnixMilli()
	view, err := c.SupportRouteDiagnostic.Request(ctx, tx, scope, sealed)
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
	if err := c.SupportRouteDiagnostic.Revalidate(ctx, tx, scope, at); err != nil {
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
	after, err := c.SupportRouteDiagnostic.Epoch(ctx)
	if err != nil || after != before || current().UnixMilli() >= until || ctx.Err() != nil {
		return nil, enrollment.ErrUnavailable
	}
	// A committed admission can outlive a lost reply. Revalidate actual original
	// authority and signed activation in a fresh restricted transaction before
	// projecting even the closed metadata; no second admission or new proof.
	fresh, err := c.Store.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, enrollment.ErrUnavailable
	}
	defer fresh.Rollback()
	freshScope := scope
	freshScope.ObservedAtMs = current().UnixMilli()
	if c.SupportRouteDiagnostic.Revalidate(ctx, fresh, freshScope, current()) != nil || current().UnixMilli() >= until || ctx.Err() != nil {
		return nil, enrollment.ErrUnavailable
	}
	return view, nil
}

func routeDiagnosticCommandID(actor, request string) string {
	id, _ := supportdiagnosticstore.CommandID(actor, request)
	return id
}
func routeDiagnosticAdmissionAAD(id string) string {
	return "support-route-diagnostic/admission/v1/" + id
}
