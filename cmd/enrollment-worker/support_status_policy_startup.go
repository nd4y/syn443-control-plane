package main

import (
	"context"
	"path/filepath"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/deviceprovisioning"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusauthority"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusstore"
)

const supportStatusEpochEnvironment = "SYN443_SUPPORT_STATUS_EPOCH_FILE"

type supportStatusPolicyStartup struct {
	head supportstatusauthority.EpochHead
}

func (*supportStatusPolicyStartup) String() string   { return "SupportStatusPolicyStartup([redacted])" }
func (*supportStatusPolicyStartup) GoString() string { return "SupportStatusPolicyStartup([redacted])" }

// The same owner-configured epoch-file environment used by the APIs is the only
// opt-in. An absent/empty value reads no file and needs no provisioning runtime.
func readSupportStatusPolicyStartup(getenv func(string) string, configuration *configurationStartup,
	read func(string) (supportstatusauthority.EpochHead, error)) (*supportStatusPolicyStartup, error) {
	if getenv == nil {
		return nil, identity.ErrInvalid
	}
	path := getenv(supportStatusEpochEnvironment)
	if path == "" {
		return nil, nil
	}
	if configuration == nil || read == nil || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, identity.ErrInvalid
	}
	head, err := read(path)
	if err != nil || head == nil {
		return nil, identity.ErrInvalid
	}
	check, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	epoch, err := head(check)
	if err != nil || check.Err() != nil || epoch < 1 || epoch > supportstatus.MaxInteger {
		return nil, identity.ErrInvalid
	}
	return &supportStatusPolicyStartup{head: head}, nil
}

// The ordinary guarded publisher and installed configuration authority remain
// prerequisites. Only existing roots and the already loaded POLICY key are used.
func (s *supportStatusPolicyStartup) install(ctx context.Context, publisher *enrollment.Publisher,
	configuration *configurationStartup, config enrollment.Config) (*deviceprovisioning.SupportStatusPolicyIssuer, error) {
	if s == nil {
		return nil, nil
	}
	if ctx == nil || ctx.Err() != nil || s.head == nil || publisher == nil || publisher.Store == nil ||
		publisher.Configurations == nil || configuration == nil {
		return nil, identity.ErrInvalid
	}
	check, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	epoch, err := s.head(check)
	if err != nil || check.Err() != nil || epoch < 1 || epoch > supportstatus.MaxInteger {
		return nil, identity.ErrInvalid
	}
	configRoots, err := configuration.config.PublicRoots()
	if err != nil {
		return nil, identity.ErrInvalid
	}
	policyRoots, err := enrollment.PublicRoots(config)
	if err != nil || check.Err() != nil {
		return nil, identity.ErrInvalid
	}
	issuer, err := deviceprovisioning.NewSupportStatusPolicyIssuer(publisher.Store, s.head, supportstatusstore.Issuer{
		ConfigRoots: configRoots, PolicyRoots: policyRoots, PolicyKeyID: publisher.KeyID, PolicyKey: publisher.Key,
	})
	if err != nil || issuer == nil || check.Err() != nil {
		return nil, identity.ErrInvalid
	}
	return issuer, nil
}

type supportStatusPolicyRunner interface {
	RunOnce(context.Context, time.Time) (bool, error)
}

// One sequential bounded step. A nil runner has no clock/SQL activity. The main
// loop passes a nonnil concrete issuer only after explicit startup opt-in.
func runSupportStatusPolicyStep(ctx context.Context, issuer supportStatusPolicyRunner,
	clock func(context.Context, time.Time) (time.Time, error)) error {
	if issuer == nil {
		return nil
	}
	if ctx == nil || clock == nil {
		return identity.ErrInvalid
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	step, stop := context.WithTimeout(ctx, 5*time.Second)
	defer stop()
	now, err := clock(step, time.Now())
	if err != nil || step.Err() != nil {
		return enrollment.ErrUnavailable
	}
	if _, err = issuer.RunOnce(step, now); err != nil || step.Err() != nil {
		return enrollment.ErrUnavailable
	}
	return nil
}
