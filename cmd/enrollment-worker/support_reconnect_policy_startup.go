package main

import (
	"context"

	"github.com/nd4y/syn443-control-plane/internal/deviceprovisioning"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/supportreconnectstore"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusauthority"
)

func readSupportReconnectPolicyStartup(ctx context.Context, path string, configuration *configurationStartup) (supportstatusauthority.EpochHead, error) {
	if path == "" {
		return nil, nil
	}
	// The enrollment worker's embedded mode loads the CONFIG private key.
	// Reconnect only accepts the separate CONFIG signer in external mode.
	if configuration == nil || configuration.mode != configurationQueueExternal {
		return nil, identity.ErrInvalid
	}
	return deviceprovisioning.LoadSupportReconnectWorkerEpoch(ctx, path)
}

func installSupportReconnectPolicy(ctx context.Context, head supportstatusauthority.EpochHead, publisher *enrollment.Publisher,
	configuration *configurationStartup, config enrollment.Config) (*deviceprovisioning.SupportReconnectPolicyIssuer, error) {
	if head == nil {
		return nil, nil
	}
	if ctx == nil || ctx.Err() != nil || publisher == nil || publisher.Store == nil || publisher.Configurations == nil ||
		configuration == nil || configuration.mode != configurationQueueExternal {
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
	issuer, err := deviceprovisioning.NewSupportReconnectPolicyIssuer(publisher.Store, head, supportreconnectstore.Issuer{
		ConfigRoots: configRoots, PolicyRoots: policyRoots, PolicyKeyID: publisher.KeyID, PolicyKey: publisher.Key,
	})
	if err != nil || issuer.CheckRuntime(ctx) != nil {
		return nil, identity.ErrInvalid
	}
	return issuer, nil
}
