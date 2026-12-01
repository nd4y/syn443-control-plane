package main

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"
	"time"
)

type loopWithSupportStatus struct {
	loopWithDiagnosticApproval
	enabled       bool
	approveStatus func(context.Context, time.Time) error
}

func (w loopWithSupportStatus) SupportStatusApprovalEnabled() bool { return w.enabled }

func (w loopWithSupportStatus) RunSupportStatusApprovalOnce(ctx context.Context, now time.Time) error {
	return w.approveStatus(ctx, now)
}

func TestSupportStatusApprovalRunsAfterBothExistingStepsWithFreshBoundedClock(t *testing.T) {
	var output bytes.Buffer
	var sequence []string
	var clocks []context.Context
	var walls []time.Time
	base := time.Unix(1_800_000_000, 0)
	worker := loopWithSupportStatus{
		loopWithDiagnosticApproval: loopWithDiagnosticApproval{
			loopWorker: loopWorker{
				now: func(ctx context.Context, wall time.Time) (time.Time, error) {
					clocks = append(clocks, ctx)
					walls = append(walls, wall)
					sequence = append(sequence, "clock")
					return base.Add(time.Duration(len(clocks)) * time.Second), nil
				},
				step: func(ctx context.Context, now time.Time) error {
					if ctx != clocks[0] || now != base.Add(time.Second) || ctx.Err() != nil {
						t.Fatal("ordinary step lost its clock or context")
					}
					sequence = append(sequence, "configuration")
					return nil
				},
			},
			approve: func(ctx context.Context, now time.Time) error {
				if ctx != clocks[1] || now != base.Add(2*time.Second) || clocks[0].Err() != context.Canceled {
					t.Fatal("diagnostics did not follow the completed ordinary step")
				}
				sequence = append(sequence, "diagnostics")
				return nil
			},
		},
		enabled: true,
		approveStatus: func(ctx context.Context, now time.Time) error {
			deadline, ok := ctx.Deadline()
			if len(clocks) != 3 || ctx != clocks[2] || now != base.Add(3*time.Second) ||
				clocks[1].Err() != context.Canceled || ctx.Err() != nil ||
				!ok || !deadline.After(walls[2]) || deadline.After(walls[2].Add(4*time.Second)) {
				t.Fatal("support status did not own a fresh bounded clock after diagnostics")
			}
			sequence = append(sequence, "support-status")
			return nil
		},
	}
	err := runLoop(context.Background(), worker, &output, func(context.Context) bool {
		if len(clocks) != 3 || clocks[2].Err() != context.Canceled {
			t.Fatal("support approval context stayed active while idle")
		}
		sequence = append(sequence, "wait")
		return false
	})
	want := []string{"clock", "configuration", "clock", "diagnostics", "clock", "support-status", "wait"}
	if err != nil || !slices.Equal(sequence, want) || output.Len() != 0 {
		t.Fatal("support status changed the ordinary scheduler sequence", sequence, err)
	}
}

func TestSupportStatusApprovalDisabledDoesNotReadClock(t *testing.T) {
	var output bytes.Buffer
	clocks, calls := 0, 0
	ordinary := func(context.Context, time.Time) error {
		calls++
		return nil
	}
	worker := loopWithSupportStatus{
		loopWithDiagnosticApproval: loopWithDiagnosticApproval{
			loopWorker: loopWorker{
				now: func(context.Context, time.Time) (time.Time, error) {
					clocks++
					return time.Unix(1_800_000_001, 0), nil
				},
				step: ordinary,
			},
			approve: ordinary,
		},
		approveStatus: func(context.Context, time.Time) error {
			t.Fatal("disabled support status dispatched")
			return nil
		},
	}
	if err := runLoop(context.Background(), worker, &output, func(context.Context) bool { return false }); err != nil ||
		clocks != 2 || calls != 2 || output.Len() != 0 {
		t.Fatal("disabled support status changed the existing steps", clocks, calls, err)
	}
}

func TestSupportStatusApprovalClockFailureNeverRunsOrLeaks(t *testing.T) {
	failure := errors.New("synthetic internal approval detail")
	base := time.Unix(1_800_000_001, 0)
	for _, tc := range []struct {
		name      string
		now       time.Time
		clockErr  error
		stepCalls int
	}{
		{"failed-clock", base, failure, 0},
		{"zero-clock", time.Time{}, nil, 0},
		{"step-error", base, nil, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var output bytes.Buffer
			clocks, ordinaryCalls, calls := 0, 0, 0
			worker := loopWithSupportStatus{
				loopWithDiagnosticApproval: loopWithDiagnosticApproval{
					loopWorker: loopWorker{
						now: func(context.Context, time.Time) (time.Time, error) {
							clocks++
							if clocks == 3 {
								return tc.now, tc.clockErr
							}
							return base, nil
						},
						step: func(context.Context, time.Time) error { ordinaryCalls++; return nil },
					},
					approve: func(context.Context, time.Time) error { ordinaryCalls++; return nil },
				},
				enabled: true,
				approveStatus: func(context.Context, time.Time) error {
					calls++
					return failure
				},
			}
			if err := runLoop(context.Background(), worker, &output, func(context.Context) bool { return false }); err != nil ||
				clocks != 3 || ordinaryCalls != 2 || calls != tc.stepCalls || output.String() != "support_status_approval_step_unavailable\n" {
				t.Fatal("failed clock gained a dispatch, changed another step, or leaked detail", err)
			}
		})
	}
}

func TestSupportStatusApprovalCancellationJoinsActiveStep(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var output bytes.Buffer
	started := make(chan context.Context, 1)
	left := make(chan struct{})
	idle := make(chan struct{}, 1)
	done := make(chan error, 1)
	noOp := func(context.Context, time.Time) error { return nil }
	worker := loopWithSupportStatus{
		loopWithDiagnosticApproval: loopWithDiagnosticApproval{
			loopWorker: loopWorker{
				now:  func(context.Context, time.Time) (time.Time, error) { return time.Unix(1_800_000_001, 0), nil },
				step: noOp,
			},
			approve: noOp,
		},
		enabled: true,
		approveStatus: func(ctx context.Context, _ time.Time) error {
			started <- ctx
			<-ctx.Done()
			close(left)
			return ctx.Err()
		},
	}
	go func() {
		done <- runLoop(ctx, worker, &output, func(context.Context) bool {
			idle <- struct{}{}
			return false
		})
	}()
	select {
	case step := <-started:
		deadline, ok := step.Deadline()
		if !ok || time.Until(deadline) > 4*time.Second {
			t.Fatal("active support status has no bounded deadline")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("support approval did not start")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil || output.Len() != 0 || len(idle) != 0 {
			t.Fatal("shutdown leaked a diagnostic or advanced to the idle loop", err)
		}
		select {
		case <-left:
		default:
			t.Fatal("shutdown finished before the status approval step returned")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("cancellation did not reach the active status approval")
	}
}
