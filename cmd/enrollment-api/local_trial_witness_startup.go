package main

import (
	"context"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusauthority"
)

const localTrialWitnessEpochEnvironment = "SYN443_LOCAL_TRIAL_WITNESS_EPOCH_FILE"

// The explicit path points to the independently maintained deployment epoch.
// Startup verifies existing restricted privileges without running migrations.
func installEnrollmentLocalTrialWitness(ctx context.Context, api *enrollment.API, epochPath string) error {
	if epochPath == "" {
		return nil
	}
	if ctx == nil || ctx.Err() != nil {
		return identity.ErrInvalid
	}
	head, err := supportstatusauthority.FileEpochHead(epochPath)
	if err != nil {
		return identity.ErrInvalid
	}
	check, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := api.InstallLocalTrialBootstrapWitness(check, head); err != nil {
		return identity.ErrInvalid
	}
	return nil
}
