package main

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
)

func TestSupportReconnectPolicyStartupRequiresExplicitExternalConfig(t *testing.T) {
	head, err := readSupportReconnectPolicyStartup(nil, "", nil)
	if err != nil || head != nil {
		t.Fatal("absent reconnect setting depended on enrollment runtime")
	}
	if worker, err := installSupportReconnectPolicy(nil, nil, nil, nil, enrollment.Config{}); err != nil || worker != nil {
		t.Fatal("disabled option opened POLICY dependencies")
	}
	for _, config := range []*configurationStartup{nil, {mode: configurationQueueEmbedded}} {
		if head, err := readSupportReconnectPolicyStartup(t.Context(), "explicit-invalid-epoch-path", config); head != nil ||
			!errors.Is(err, identity.ErrInvalid) {
			t.Fatal("missing or embedded CONFIG allowed reconnect startup")
		}
	}
	config := &configurationStartup{mode: configurationQueueExternal}
	if head, err := readSupportReconnectPolicyStartup(t.Context(), "relative-epoch", config); head != nil || err == nil {
		t.Fatal("external CONFIG accepted a relative epoch path")
	}
}

type reconnectPolicyRunFunc func(context.Context, time.Time) (bool, error)

func (f reconnectPolicyRunFunc) RunOnce(ctx context.Context, now time.Time) (bool, error) {
	return f(ctx, now)
}

func TestSupportReconnectPolicyStepUsesTrustedClockAndBoundedCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	calls := 0
	work := reconnectPolicyRunFunc(func(step context.Context, at time.Time) (bool, error) {
		calls++
		if deadline, ok := step.Deadline(); !ok || time.Until(deadline) <= 0 || time.Until(deadline) > 5*time.Second ||
			at != time.Unix(1_800_000_000, 0) {
			t.Fatal("POLICY step lacked its trusted clock or budget")
		}
		cancel()
		return true, nil
	})
	if err := runSupportPolicyStep(ctx, work, func(context.Context, time.Time) (time.Time, error) {
		return time.Time{}, nil
	}); !errors.Is(err, enrollment.ErrUnavailable) || calls != 0 {
		t.Fatal("zero trusted clock reached reconnect signing")
	}
	if err := runSupportPolicyStep(ctx, work, func(context.Context, time.Time) (time.Time, error) {
		return time.Unix(1_800_000_000, 0), nil
	}); !errors.Is(err, enrollment.ErrUnavailable) || calls != 1 {
		t.Fatal("POLICY cancellation confirmed an incomplete step")
	}
}
