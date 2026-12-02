package main

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"
)

type loopWithRouteDiagnosticApproval struct {
	loopWorker
	enabled bool
	approve func(context.Context, time.Time) error
}

func (w loopWithRouteDiagnosticApproval) RouteDiagnosticApprovalEnabled() bool { return w.enabled }
func (w loopWithRouteDiagnosticApproval) RunRouteDiagnosticApprovalOnce(ctx context.Context, now time.Time) error {
	return w.approve(ctx, now)
}

func TestRouteDiagnosticApprovalUsesOnlyExplicitTrustedSerialStep(t *testing.T) {
	for _, test := range []struct {
		name                      string
		enabled, denyClock        bool
		wantClocks, wantApprovals int
		wantLog                   string
	}{
		{name: "disabled", wantClocks: 1},
		{name: "enabled", enabled: true, wantClocks: 2, wantApprovals: 1},
		{name: "clock unavailable", enabled: true, denyClock: true, wantClocks: 2, wantLog: "support_route_diagnostic_approval_step_unavailable\n"},
	} {
		t.Run(test.name, func(t *testing.T) {
			at := time.Unix(1800000000, 0)
			var output bytes.Buffer
			var previous context.Context
			clocks, approvals := 0, 0
			w := loopWithRouteDiagnosticApproval{
				loopWorker: loopWorker{
					now: func(ctx context.Context, _ time.Time) (time.Time, error) {
						if previous != nil && previous.Err() != context.Canceled {
							t.Fatal("previous owner remained active")
						}
						previous = ctx
						clocks++
						if test.denyClock && clocks == 2 {
							return time.Time{}, errors.New("synthetic private failure detail")
						}
						return at, nil
					},
					step: func(ctx context.Context, now time.Time) error {
						if ctx != previous || at != now {
							t.Fatal("normal configuration no longer uses its own clock")
						}
						return nil
					},
				},
				enabled: test.enabled,
				approve: func(ctx context.Context, now time.Time) error {
					end, bounded := ctx.Deadline()
					if ctx != previous || now != at || !bounded || time.Until(end) > 4*time.Second {
						t.Fatal("route approval lost the trusted bounded owner")
					}
					approvals++
					return nil
				},
			}
			if err := runLoop(t.Context(), w, &output, func(context.Context) bool { return false }); err != nil ||
				clocks != test.wantClocks || approvals != test.wantApprovals || output.String() != test.wantLog || previous.Err() != context.Canceled {
				t.Fatal("route diagnostic scheduling escaped its bounded serial opt-in")
			}
		})
	}
}
