package main

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"
	"time"
)

type loopWithReconnectApproval struct {
	loopWithSupportStatus
	reconnect bool
	approve   func(context.Context, time.Time) error
}

func (w loopWithReconnectApproval) SupportReconnectApprovalEnabled() bool { return w.reconnect }
func (w loopWithReconnectApproval) RunSupportReconnectApprovalOnce(ctx context.Context, now time.Time) error {
	return w.approve(ctx, now)
}

func TestSupportReconnectApprovalUsesOnlyOptInTrustedSerialStep(t *testing.T) {
	for _, tc := range []struct {
		name    string
		enabled bool
		failed  bool
	}{{"disabled", false, false}, {"enabled", true, false}, {"failed clock", true, true}} {
		t.Run(tc.name, func(t *testing.T) {
			var output bytes.Buffer
			var sequence []string
			var previous context.Context
			now := time.Unix(1_800_000_000, 0)
			clocks := 0
			record := func(name string) func(context.Context, time.Time) error {
				return func(ctx context.Context, at time.Time) error {
					if ctx != previous || ctx.Err() != nil || at != now {
						t.Fatal("scheduled work did not use its own trusted clock")
					}
					if name == "reconnect" {
						deadline, ok := ctx.Deadline()
						if !ok || time.Until(deadline) > 4*time.Second {
							t.Fatal("reconnect work had no bounded deadline")
						}
					}
					sequence = append(sequence, name)
					return nil
				}
			}
			w := loopWithReconnectApproval{
				loopWithSupportStatus: loopWithSupportStatus{
					loopWithDiagnosticApproval: loopWithDiagnosticApproval{
						loopWorker: loopWorker{now: func(ctx context.Context, _ time.Time) (time.Time, error) {
							if previous != nil && previous.Err() != context.Canceled {
								t.Fatal("approval steps overlapped")
							}
							previous = ctx
							clocks++
							sequence = append(sequence, "clock")
							if tc.failed && clocks == 4 {
								return time.Time{}, errors.New("synthetic sensitive clock failure")
							}
							return now, nil
						}, step: record("configuration")},
						approve: record("diagnostics"),
					},
					enabled: true, approveStatus: record("status"),
				},
				reconnect: tc.enabled, approve: record("reconnect"),
			}
			err := runLoop(t.Context(), w, &output, func(context.Context) bool {
				if previous.Err() != context.Canceled {
					t.Fatal("idle loop kept an approval context")
				}
				return false
			})
			want := []string{"clock", "configuration", "clock", "diagnostics", "clock", "status"}
			var log string
			if tc.enabled {
				want = append(want, "clock")
				if tc.failed {
					log = "support_reconnect_approval_step_unavailable\n"
				} else {
					want = append(want, "reconnect")
				}
			}
			if err != nil || !slices.Equal(sequence, want) || output.String() != log {
				t.Fatal("reconnect changed another worker step or leaked a diagnostic", err)
			}
		})
	}
}
