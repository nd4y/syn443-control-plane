package main

import (
	"context"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/deviceprovisioning"
	"github.com/nd4y/syn443-control-plane/internal/identity"
)

func installControlSupportRouteDiagnostic(ctx context.Context, control *deviceprovisioning.ConfigurationControl,
	runtime deviceprovisioning.RouteDiagnosticControlRuntime) error {
	if runtime.Epoch == nil && runtime.Activation == nil && runtime.Retention == 0 {
		return nil
	}
	if ctx == nil || ctx.Err() != nil {
		return identity.ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if control == nil || control.SupportRouteDiagnostic != nil || runtime.Epoch == nil || runtime.Activation == nil ||
		deviceprovisioning.RouteDiagnosticControlSchemaAvailable(ctx, control.Store) != nil {
		return identity.ErrInvalid
	}
	if _, err := runtime.Epoch(ctx); err != nil {
		return identity.ErrInvalid
	}
	backend, err := deviceprovisioning.NewRouteDiagnosticOperator(control.Store, runtime.Epoch, runtime.Activation, runtime.Retention)
	if err != nil {
		return identity.ErrInvalid
	}
	control.SupportRouteDiagnostic = backend
	return nil
}
