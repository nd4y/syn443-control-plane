package main

import (
	"context"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/deviceprovisioning"
)

func TestControlRouteDiagnosticStartupIsExplicitAndRejectsIncompleteAuthority(t *testing.T) {
	if installControlSupportRouteDiagnostic(nil, nil, deviceprovisioning.RouteDiagnosticControlRuntime{}) != nil {
		t.Fatal("default attempted route activation")
	}
	for _, runtime := range []deviceprovisioning.RouteDiagnosticControlRuntime{
		{Epoch: func(context.Context) (int64, error) {
			t.Error("head read before configured restricted service")
			return 4, nil
		}},
		{Activation: &deviceprovisioning.RouteDiagnosticActivationInspectionClient{}},
		{Retention: time.Hour},
	} {
		control := &deviceprovisioning.ConfigurationControl{}
		if installControlSupportRouteDiagnostic(t.Context(), control, runtime) == nil || control.SupportRouteDiagnostic != nil {
			t.Fatal("incomplete authority installed")
		}
	}
}
