package deviceprovisioning

import (
	"context"
	"errors"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/catalog"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
)

// InvitationCatalogDispatch maps only the scoped interactive challenge to
// the console's step-up flow. Other denials keep the normal session policy.
func InvitationCatalogDispatch(service *invitation.AdminService) catalog.ExternalAction {
	if service == nil {
		return nil
	}
	return func(ctx context.Context, token, proof string, raw []byte, now time.Time) (any, error) {
		value, err := service.Dispatch(ctx, token, proof, raw, now)
		switch {
		case errors.Is(err, invitation.ErrReauthentication):
			err = catalog.ErrReauthentication
		case errors.Is(err, invitation.ErrDenied), errors.Is(err, invitation.ErrExpired):
			err = catalog.ErrDenied
		case errors.Is(err, invitation.ErrConflict):
			err = catalog.ErrConflict
		case errors.Is(err, invitation.ErrUnavailable):
			err = catalog.ErrUnavailable
		}
		return value, err
	}
}
