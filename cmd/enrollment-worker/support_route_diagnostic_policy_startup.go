package main

import (
	"context"

	"github.com/nd4y/syn443-control-plane/internal/deviceprovisioning"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
)

func readRouteDiagnosticPolicyStartup(ctx context.Context, epochFile, clientFile string,
	configuration *configurationStartup) (deviceprovisioning.RouteDiagnosticWorkerRuntime, error) {
	if (epochFile != "" || clientFile != "") && (configuration == nil || configuration.mode != configurationQueueExternal) {
		return deviceprovisioning.RouteDiagnosticWorkerRuntime{}, identity.ErrInvalid
	}
	return deviceprovisioning.ReadRouteDiagnosticWorkerRuntime(ctx, epochFile, clientFile)
}

func installRouteDiagnosticPolicy(ctx context.Context, runtime deviceprovisioning.RouteDiagnosticWorkerRuntime,
	publisher *enrollment.Publisher, configuration *configurationStartup,
	config enrollment.Config) (*deviceprovisioning.RouteDiagnosticPolicyIssuer, error) {
	if runtime.Epoch == nil && runtime.Activation == nil {
		return nil, nil
	}
	if ctx == nil || ctx.Err() != nil || runtime.Epoch == nil || runtime.Activation == nil || publisher == nil ||
		publisher.Store == nil || publisher.Configurations == nil || configuration == nil || configuration.mode != configurationQueueExternal {
		return nil, identity.ErrInvalid
	}
	configRoots, err := configuration.config.PublicRoots()
	if err != nil {
		return nil, identity.ErrInvalid
	}
	policyRoots, err := enrollment.PublicRoots(config)
	if err != nil {
		return nil, identity.ErrInvalid
	}
	return deviceprovisioning.NewRouteDiagnosticPolicyIssuer(ctx, publisher.Store.DB, runtime.Epoch, runtime.Activation,
		publisher.KeyID, publisher.Key, configRoots, policyRoots)
}
