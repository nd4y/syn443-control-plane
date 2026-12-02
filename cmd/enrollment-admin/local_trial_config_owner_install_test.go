package main

import (
	"errors"
	"testing"

	"github.com/nd4y/syn443-control-plane/internal/identity"
)

func TestLocalTrialConfigOwnerCLIRejectsImplicitOrExtraArguments(t *testing.T) {
	t.Setenv("SYN443_ENROLLMENT_CONFIG", "must-not-read-owner-config")
	for _, args := range [][]string{nil, {"upgrade-local-trial-config", "all"}, {"upgrade-local-trial-config", "--enable"}, {"upgrade-local-trial-config", "--config", "other"}} {
		if err := runArguments(args, nil, nil); !errors.Is(err, identity.ErrInvalid) {
			t.Fatal("implicit owner scope accepted", err)
		}
	}
}
