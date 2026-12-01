package main

import (
	"errors"
	"testing"

	"github.com/nd4y/syn443-control-plane/internal/identity"
)

func TestRouteDiagnosticOwnerCLIRejectsImplicitOrExtraArguments(t *testing.T) {
	// Invalid syntax must stop before reading even a configured secret path.
	t.Setenv("SYN443_ENROLLMENT_CONFIG", "must-not-read-owner-config")
	for _, args := range [][]string{nil, {"upgrade-support-route-diagnostic", "all"}, {"upgrade-support-route-diagnostic", "--enable"}, {"upgrade-support-route-diagnostic", "--config", "other"}} {
		if err := runArguments(args, nil, nil); !errors.Is(err, identity.ErrInvalid) {
			t.Fatal("owner upgrade accepted implicit scope or extra arguments", err)
		}
	}
}
