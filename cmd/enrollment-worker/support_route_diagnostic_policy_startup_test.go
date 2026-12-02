package main

import (
	"errors"
	"testing"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
)

func TestRouteDiagnosticPolicyStartupRequiresExternalConfigAndPinnedRole(t *testing.T) {
	ctx := t.Context()
	normal, err := readRouteDiagnosticPolicyStartup(ctx, "", "", nil)
	issuer, installErr := installRouteDiagnosticPolicy(ctx, normal, nil, nil, enrollment.Config{})
	if err != nil || installErr != nil || issuer != nil || normal.Epoch != nil || normal.Activation != nil {
		t.Fatal("ordinary publisher gained a route diagnostic signer")
	}
	if runtime, err := readRouteDiagnosticPolicyStartup(ctx, "epoch", "node", nil); !errors.Is(err, identity.ErrInvalid) ||
		runtime.Epoch != nil || runtime.Activation != nil {
		t.Fatal("route policy accepted a non-external configuration signer")
	}
	external := &configurationStartup{mode: configurationQueueExternal}
	if runtime, err := readRouteDiagnosticPolicyStartup(ctx, "epoch", "", external); !errors.Is(err, enrollment.ErrDenied) ||
		runtime.Epoch != nil || runtime.Activation != nil {
		t.Fatal("route policy accepted a missing pinned activation client")
	}
}
