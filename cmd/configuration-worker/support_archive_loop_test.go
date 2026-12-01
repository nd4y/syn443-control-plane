package main

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"
)

type loopWithArchiveApproval struct {
	loopWorker
	enabled bool
	approve func(context.Context, time.Time) error
}

func (w loopWithArchiveApproval) SupportArchiveApprovalEnabled() bool { return w.enabled }
func (w loopWithArchiveApproval) RunSupportArchiveApprovalOnce(ctx context.Context, now time.Time) error {
	return w.approve(ctx, now)
}

func TestSupportArchiveApprovalUsesOnlyAnExplicitTrustedSerialStep(t *testing.T) {
	for _, test := range []struct {
		name                      string
		enabled, failClock        bool
		wantClocks, wantApprovals int
		wantLog                   string
	}{
		{name: "disabled", wantClocks: 1},
		{name: "enabled", enabled: true, wantClocks: 2, wantApprovals: 1},
		{name: "unavailable clock", enabled: true, failClock: true, wantClocks: 2, wantLog: "support_archive_approval_step_unavailable\n"},
	} {
		t.Run(test.name, func(t *testing.T) {
			now := time.Unix(1_800_000_000, 0)
			var owner context.Context
			var output bytes.Buffer
			clocks, approvals := 0, 0
			worker := loopWithArchiveApproval{
				loopWorker: loopWorker{
					now: func(ctx context.Context, _ time.Time) (time.Time, error) {
						if owner != nil && owner.Err() != context.Canceled {
							t.Fatal("previous step still active")
						}
						owner = ctx
						clocks++
						if test.failClock && clocks == 2 {
							return time.Time{}, errors.New("synthetic clock detail")
						}
						return now, nil
					},
					step: func(ctx context.Context, at time.Time) error {
						if ctx != owner || at != now {
							t.Fatal("ordinary configuration lost its clock")
						}
						return nil
					},
				},
				enabled: test.enabled,
				approve: func(ctx context.Context, at time.Time) error {
					deadline, bounded := ctx.Deadline()
					if ctx != owner || at != now || !bounded || time.Until(deadline) > 4*time.Second {
						t.Fatal("archive step lost its trusted clock or deadline")
					}
					approvals++
					return nil
				},
			}
			err := runLoop(t.Context(), worker, &output, func(context.Context) bool { return false })
			if err != nil || clocks != test.wantClocks || approvals != test.wantApprovals ||
				output.String() != test.wantLog || owner.Err() != context.Canceled {
				t.Fatal("archive scheduling changed another step or leaked clock details", err)
			}
		})
	}
}
