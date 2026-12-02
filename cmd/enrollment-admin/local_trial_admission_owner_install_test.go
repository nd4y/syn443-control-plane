package main

import (
	"errors"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"testing"
)

func TestLocalTrialAdmissionOwnerCLIRequiresExactExplicitCommand(t *testing.T) {
	t.Setenv("SYN443_ENROLLMENT_CONFIG", "must-not-read-owner-config")
	for _, args := range [][]string{nil, {"upgrade-local-trial-admission", "all"}, {"upgrade-local-trial-admission", "--enable"}, {"upgrade-local-trial-admission", "--config", "other"}} {
		if err := runArguments(args, nil, nil); !errors.Is(err, identity.ErrInvalid) {
			t.Fatal("implicit owner scope accepted", err)
		}
	}
}
