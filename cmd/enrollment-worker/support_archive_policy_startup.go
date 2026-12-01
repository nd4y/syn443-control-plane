package main

import (
	"context"

	"github.com/nd4y/syn443-control-plane/internal/deviceprovisioning"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusauthority"
)

func readSupportArchivePolicyStartup(ctx context.Context, path string, configuration *configurationStartup) (supportstatusauthority.EpochHead, error) {
	if path == "" {
		return nil, nil
	}
	if configuration == nil || configuration.mode != configurationQueueExternal {
		return nil, identity.ErrInvalid
	}
	return deviceprovisioning.LoadSupportArchiveWorkerEpoch(ctx, path)
}

func installSupportArchivePolicy(ctx context.Context, head supportstatusauthority.EpochHead, publisher *enrollment.Publisher,
	configuration *configurationStartup, config enrollment.Config) (*deviceprovisioning.SupportArchivePolicyIssuer, error) {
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
	issuer, err := deviceprovisioning.NewSupportArchivePolicyIssuer(publisher.Store, head, publisher.KeyID, publisher.Key, configRoots, policyRoots)
	if err != nil || issuer.CheckRuntime(ctx) != nil {
		return nil, identity.ErrInvalid
	}
	return issuer, nil
}
