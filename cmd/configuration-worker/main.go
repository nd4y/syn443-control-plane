// Independent administrative configuration publication. This executable never
// loads enrollment grants/keys or installs NetworkAuthority in device renewal.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/deviceprovisioning"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
)

var errWorkerFailed = errors.New("configuration_worker_failed")

type configurationWorker interface {
	Now(context.Context, time.Time) (time.Time, error)
	RunOnce(context.Context, time.Time) error
}

type diagnosticApprovalWorker interface {
	RunDiagnosticApprovalOnce(context.Context, time.Time) error
}

type supportStatusApprovalWorker interface {
	SupportStatusApprovalEnabled() bool
	RunSupportStatusApprovalOnce(context.Context, time.Time) error
}

type supportReconnectApprovalWorker interface {
	SupportReconnectApprovalEnabled() bool
	RunSupportReconnectApprovalOnce(context.Context, time.Time) error
}

type supportArchiveApprovalWorker interface {
	SupportArchiveApprovalEnabled() bool
	RunSupportArchiveApprovalOnce(context.Context, time.Time) error
}

type routeDiagnosticApprovalWorker interface {
	RouteDiagnosticApprovalEnabled() bool
	RunRouteDiagnosticApprovalOnce(context.Context, time.Time) error
}

func runApprovalStep(ctx context.Context, worker configurationWorker, approve func(context.Context, time.Time) error) error {
	step, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	now, err := worker.Now(step, time.Now())
	if err == nil && (now.IsZero() || step.Err() != nil) {
		err = errWorkerFailed
	}
	if err == nil {
		err = approve(step, now)
	}
	if err == nil {
		err = step.Err()
	}
	return err
}

func waitTick(ctx context.Context) bool {
	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

// One bounded worker, no overlapping ticks or catch-up queue. Clock failure
// cannot fall back to wall time or execute a publication. Injected wait is an
// internal test seam, never a configuration flag that can remove the budget.
func runLoop(ctx context.Context, worker configurationWorker, output io.Writer, wait func(context.Context) bool) error {
	if ctx == nil || worker == nil || output == nil || wait == nil {
		return errWorkerFailed
	}
	for ctx.Err() == nil {
		step, cancel := context.WithTimeout(ctx, 20*time.Second)
		now, e := worker.Now(step, time.Now())
		if e == nil && (now.IsZero() || step.Err() != nil) {
			e = errWorkerFailed
		}
		if e == nil {
			e = worker.RunOnce(step, now)
		}
		cancel()
		if ctx.Err() != nil {
			return nil
		}
		if e != nil {
			_, _ = fmt.Fprintln(output, "configuration_step_unavailable")
		}
		if diagnostics, supported := worker.(diagnosticApprovalWorker); supported {
			step, cancel := context.WithTimeout(ctx, 4*time.Second)
			now, err := worker.Now(step, time.Now())
			if err == nil {
				err = diagnostics.RunDiagnosticApprovalOnce(step, now)
			}
			cancel()
			if ctx.Err() != nil {
				return nil
			}
			if err != nil {
				_, _ = fmt.Fprintln(output, "diagnostic_approval_step_unavailable")
			}
		}
		if status, supported := worker.(supportStatusApprovalWorker); supported && status.SupportStatusApprovalEnabled() {
			err := runApprovalStep(ctx, worker, status.RunSupportStatusApprovalOnce)
			if ctx.Err() != nil {
				return nil
			}
			if err != nil {
				_, _ = fmt.Fprintln(output, "support_status_approval_step_unavailable")
			}
		}
		if reconnect, supported := worker.(supportReconnectApprovalWorker); supported && reconnect.SupportReconnectApprovalEnabled() {
			err := runApprovalStep(ctx, worker, reconnect.RunSupportReconnectApprovalOnce)
			if ctx.Err() != nil {
				return nil
			}
			if err != nil {
				_, _ = fmt.Fprintln(output, "support_reconnect_approval_step_unavailable")
			}
		}
		if archive, supported := worker.(supportArchiveApprovalWorker); supported && archive.SupportArchiveApprovalEnabled() {
			err := runApprovalStep(ctx, worker, archive.RunSupportArchiveApprovalOnce)
			if ctx.Err() != nil {
				return nil
			}
			if err != nil {
				_, _ = fmt.Fprintln(output, "support_archive_approval_step_unavailable")
			}
		}
		if route, supported := worker.(routeDiagnosticApprovalWorker); supported && route.RouteDiagnosticApprovalEnabled() {
			err := runApprovalStep(ctx, worker, route.RunRouteDiagnosticApprovalOnce)
			if ctx.Err() != nil {
				return nil
			}
			if err != nil {
				_, _ = fmt.Fprintln(output, "support_route_diagnostic_approval_step_unavailable")
			}
		}
		if !wait(ctx) {
			return nil
		}
	}
	return nil
}

func run(ctx context.Context, getenv func(string) string, output io.Writer) error {
	if ctx == nil || ctx.Err() != nil || getenv == nil || output == nil {
		return errWorkerFailed
	}
	c, e := deviceprovisioning.ReadConfigurationWorkerRuntime(getenv("SYN443_CONFIGURATION_WORKER_CONFIG"))
	if e != nil {
		return errWorkerFailed
	}
	reconnectHead, e := deviceprovisioning.LoadSupportReconnectWorkerEpoch(ctx, getenv(deviceprovisioning.SupportReconnectEpochEnvironment))
	if e != nil {
		return errWorkerFailed
	}
	archiveHead, e := deviceprovisioning.LoadSupportArchiveWorkerEpoch(ctx, getenv(deviceprovisioning.SupportArchiveEpochEnvironment))
	if e != nil {
		return errWorkerFailed
	}
	routeRuntime, e := deviceprovisioning.ReadRouteDiagnosticWorkerRuntime(ctx,
		getenv(deviceprovisioning.SupportRouteDiagnosticEpochEnvironment), getenv(deviceprovisioning.SupportRouteDiagnosticClientEnvironment))
	if e != nil {
		return errWorkerFailed
	}
	key, e := enrollment.PrivateKey(getenv("SYN443_CONFIGURATION_SIGNING_KEY_FILE"))
	if e != nil {
		return errWorkerFailed
	}
	worker, e := deviceprovisioning.OpenConfigurationWorker(ctx, c, getenv("SYN443_CONFIGURATION_KEY_ID"), key, nil)
	if e != nil {
		return errWorkerFailed
	}
	defer worker.Close()
	if e := worker.InstallSupportReconnectApproval(ctx, reconnectHead); e != nil {
		return errWorkerFailed
	}
	if e := worker.InstallSupportArchiveApproval(ctx, archiveHead); e != nil {
		return errWorkerFailed
	}
	if e := worker.InstallRouteDiagnosticApproval(ctx, routeRuntime); e != nil {
		return errWorkerFailed
	}
	return runLoop(ctx, worker, output, waitTick)
}

func mainCode() (code int) {
	defer func() {
		if recover() != nil {
			fmt.Fprintln(os.Stderr, "configuration_worker_failed")
			code = 1
		}
	}()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if run(ctx, os.Getenv, os.Stderr) != nil {
		if ctx.Err() != nil {
			return 0
		}
		fmt.Fprintln(os.Stderr, "configuration_worker_failed")
		return 1
	}
	return 0
}

func main() { os.Exit(mainCode()) }
