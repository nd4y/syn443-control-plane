package deviceprovisioning

import (
	"context"
	"errors"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/catalog"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
	"github.com/nd4y/syn443-control-plane/internal/supportdiagnostic/contract"
)

// CheckRouteDiagnosticResultTransport binds the explicit private Control hook.
// It installs no SQL, listener, startup option or public/shared fallback.
func (r *RouteDiagnosticResultReader) CheckRouteDiagnosticResultTransport(ctx context.Context, origin, acr string) error {
	if r == nil || origin != r.origin || acr != r.acr {
		return catalog.ErrDenied
	}
	if err := r.CheckRuntime(ctx); err != nil {
		return catalog.ErrDenied
	}
	return nil
}

// DeliverRouteDiagnosticResult authenticates the fixed URI and exact raw body.
// Its synchronous release runs after audit commit while final authority locks
// remain held. Release may not retain the view or recursively access these rows.
func (r *RouteDiagnosticResultReader) DeliverRouteDiagnosticResult(ctx context.Context, token, proof string, raw []byte, now time.Time, release catalog.RouteDiagnosticResultRelease) error {
	if r == nil || release == nil {
		return catalog.ErrDenied
	}
	_, err := r.read(ctx, invitation.Receipt{Token: token, Proof: proof, Body: raw, URI: r.origin + contract.ResultReadPath, AcceptedAt: now.Unix()}, now, true, release)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, catalog.ErrRouteResultAuthentication):
		return catalog.ErrRouteResultAuthentication
	case errors.Is(err, errConfigurationReauthentication):
		return catalog.ErrReauthentication
	case errors.Is(err, enrollment.ErrDenied):
		return catalog.ErrDenied
	default:
		return catalog.ErrUnavailable
	}
}
