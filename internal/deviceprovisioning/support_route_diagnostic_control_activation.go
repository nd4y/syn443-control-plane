package deviceprovisioning

import (
	"context"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/supportdiagnostic/contract"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
)

type RouteDiagnosticActivationInspectionEvidence = enrollment.RouteDiagnosticActivationInspectionEvidence

// The enrollment owner retrieves/opens its own exact publication and returns
// only the verified bounded projection. CONTROL owns neither reader nor opener,
// and must retain its existing transaction/ACL/epoch/replay/precommit fences.
type RouteDiagnosticActivationInspector interface {
	InspectRouteDiagnosticActivation(context.Context, RouteDiagnosticActivationInspectionEvidence, time.Time) (contract.LiveBinding, error)
}

func inspectRouteDiagnosticActivation(ctx context.Context, inspector RouteDiagnosticActivationInspector, e RouteDiagnosticActivationInspectionEvidence, current func() time.Time) (contract.LiveBinding, error) {
	zero := contract.LiveBinding{}
	if ctx == nil || ctx.Err() != nil || inspector == nil || current == nil || e.Command.Validate() != nil ||
		current().UnixMilli() < e.Command.RequestedAtMs || current().UnixMilli() >= e.Command.ExpiresAtMs ||
		e.Authority.UntilMs <= current().UnixMilli() || e.OfflineUntilMs < e.Authority.UntilMs || e.OfflineUntilMs > contract.MaxInteger ||
		!routeDiagnosticDigest(e.EnvelopeHash) || e.Generation < 1 || e.Generation > contract.MaxInteger || e.ActivatedAtMs < 1 || e.ActivatedAtMs > current().UnixMilli() {
		return zero, enrollment.ErrDenied
	}
	expected := supportstatus.ReconnectBinding{TargetDevice: e.Command.TargetDevice, KeyThumbprint: e.Command.KeyThumbprint,
		AuthorizationBinding: e.Command.AuthorizationBinding, SecurityEpoch: e.Command.SecurityEpoch, RevocationFloor: e.Command.RevocationFloor, UntilMs: e.Authority.UntilMs}
	if e.Authority != expected {
		return zero, enrollment.ErrDenied
	}
	bounded, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	live, err := inspector.InspectRouteDiagnosticActivation(bounded, e, current())
	// An unverified active policy remains a denied CONTROL admission, including
	// unreadable/corrupt publication. No partial data or custody is delivered.
	if err != nil || bounded.Err() != nil {
		return zero, enrollment.ErrDenied
	}
	expected.UntilMs = live.UntilMs
	if live.ReconnectBinding != expected || live.RouteRef != e.Command.RouteRef || live.CheckCount < 1 || live.CheckCount > 4 ||
		current().UnixMilli() >= e.Command.ExpiresAtMs || live.UntilMs <= current().UnixMilli() || live.UntilMs > min(e.Authority.UntilMs, e.OfflineUntilMs) {
		return zero, enrollment.ErrDenied
	}
	return live, nil
}
