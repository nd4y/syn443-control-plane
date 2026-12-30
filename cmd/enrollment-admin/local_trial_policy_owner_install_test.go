package main

import (
	"errors"
	"testing"

	"github.com/nd4y/syn443-control-plane/internal/identity"
)

func TestLocalTrialPolicyOwnerCLIRequiresExactExplicitCommand(t *testing.T) {
	t.Setenv("SYN443_ENROLLMENT_CONFIG", "must-not-read-owner-config")
	for _, args := range [][]string{
		nil,
		{"upgrade-local-trial-policy", ""},
		{"upgrade-local-trial-policy", "all"},
		{"upgrade-local-trial-policy", "--enable"},
		{"upgrade-local-trial-policy", "--config", "other"},
		{"upgrade-control-plane", "upgrade-local-trial-policy"},
	} {
		if err := runArguments(args, nil, nil); !errors.Is(err, identity.ErrInvalid) {
			t.Fatal("implicit or expanded POLICY installation accepted", err)
		}
	}
}
