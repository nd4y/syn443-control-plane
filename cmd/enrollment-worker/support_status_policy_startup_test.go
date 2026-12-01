package main

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/deviceprovisioning"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusauthority"
)

func TestSupportStatusPolicyEpochOptInIsAbsentByDefaultAndRequiresRuntime(t *testing.T) {
	var names []string
	plan, err := readSupportStatusPolicyStartup(func(name string) string { names = append(names, name); return "" }, nil,
		func(string) (supportstatusauthority.EpochHead, error) {
			t.Fatal("off feature read an epoch file")
			return nil, nil
		})
	if err != nil || plan != nil || strings.Join(names, ",") != supportStatusEpochEnvironment {
		t.Fatal("absent epoch input changed ordinary worker startup")
	}
	if issuer, err := plan.install(nil, nil, nil, enrollment.Config{}); err != nil || issuer != nil {
		t.Fatal("off feature accessed startup dependencies")
	}
	path := filepath.Join(t.TempDir(), "epoch")
	if plan, err := readSupportStatusPolicyStartup(func(string) string { return path }, nil,
		func(string) (supportstatusauthority.EpochHead, error) {
			t.Fatal("missing runtime reached a file")
			return nil, nil
		}); plan != nil || !errors.Is(err, identity.ErrInvalid) {
		t.Fatal("epoch opt-in did not require provisioning runtime")
	}
	for _, value := range []string{"relative-epoch", " ", filepath.Join(t.TempDir(), "child") + string(filepath.Separator) + ".." + string(filepath.Separator) + "epoch"} {
		if plan, err := readSupportStatusPolicyStartup(func(string) string { return value }, &configurationStartup{},
			func(string) (supportstatusauthority.EpochHead, error) {
				t.Fatal("noncanonical input reached a file")
				return nil, nil
			}); plan != nil || err == nil {
			t.Fatal("relative or noncanonical epoch path enabled POLICY")
		}
	}
	for _, epoch := range []int64{0, -1, supportstatus.MaxInteger + 1} {
		if plan, err := readSupportStatusPolicyStartup(func(string) string { return path }, &configurationStartup{},
			func(string) (supportstatusauthority.EpochHead, error) {
				return func(ctx context.Context) (int64, error) {
					deadline, ok := ctx.Deadline()
					if !ok || time.Until(deadline) <= 0 || time.Until(deadline) > 2*time.Second {
						t.Fatal("epoch preflight has no bounded context")
					}
					return epoch, nil
				}, nil
			}); plan != nil || err == nil {
			t.Fatal("invalid external epoch enabled POLICY")
		}
	}
	if plan, err := readSupportStatusPolicyStartup(nil, nil, nil); plan != nil || err == nil {
		t.Fatal("missing environment reader accepted")
	}
}

func TestSupportStatusPolicyEpochUsesTheSharedOwnedBoundedReader(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX epoch file permission checks run in Actions")
	}
	path := filepath.Join(t.TempDir(), "epoch")
	read := func() (*supportStatusPolicyStartup, error) {
		return readSupportStatusPolicyStartup(func(name string) string {
			if name != supportStatusEpochEnvironment {
				t.Fatal("epoch startup read another environment setting")
			}
			return path
		}, &configurationStartup{}, supportstatusauthority.FileEpochHead)
	}
	if os.WriteFile(path, []byte("7\n"), 0600) != nil {
		t.Fatal("synthetic epoch file")
	}
	plan, err := read()
	if err != nil || plan == nil {
		t.Fatal("real shared epoch reader rejected valid startup")
	}
	if strings.Contains(fmt.Sprintf("%v %#v", plan, plan), path) {
		t.Fatal("startup formatting exposed its file path")
	}
	if os.WriteFile(path, []byte("8\n"), 0600) != nil {
		t.Fatal("synthetic epoch update")
	}
	if epoch, err := plan.head(t.Context()); err != nil || epoch != 8 {
		t.Fatal("startup cached an obsolete external epoch")
	}
	for _, raw := range []string{"", "0\n", "07\n", "+7\n", "7 \n", "9007199254740992\n", "12345678901234567\n"} {
		if os.WriteFile(path, []byte(raw), 0600) != nil {
			t.Fatal("synthetic malformed epoch file")
		}
		if plan, err := read(); plan != nil || !errors.Is(err, identity.ErrInvalid) || strings.Contains(err.Error(), path) {
			t.Fatal("malformed epoch enabled POLICY or exposed a path")
		}
	}
	if os.WriteFile(path, []byte("7\n"), 0600) != nil || os.Chmod(path, 0660) != nil {
		t.Fatal("synthetic mutable epoch file")
	}
	if plan, err := read(); plan != nil || err == nil {
		t.Fatal("group-writable epoch enabled POLICY")
	}
	if os.Chmod(path, 0600) != nil {
		t.Fatal("synthetic epoch permission restore")
	}
	link := filepath.Join(t.TempDir(), "epoch-link")
	if os.Symlink(path, link) != nil {
		t.Fatal("synthetic epoch link")
	}
	if plan, err := readSupportStatusPolicyStartup(func(string) string { return link }, &configurationStartup{}, supportstatusauthority.FileEpochHead); plan != nil || err == nil {
		t.Fatal("symlink epoch enabled POLICY")
	}
}

func policyStartupFixture(t *testing.T) (*configurationStartup, *enrollment.Publisher, enrollment.Config) {
	t.Helper()
	c, preview := configurationQueueFixture(t)
	w, _ := configurationQueueDependencies(t, c, preview)
	publisher := w.publisher()
	publisher.Configurations = &deviceprovisioning.NetworkAuthority{}
	raw, err := x509.MarshalPKIXPublicKey(&publisher.Key.PublicKey)
	if err != nil {
		t.Fatal("synthetic POLICY public root")
	}
	return &configurationStartup{mode: configurationQueueExternal, config: c}, publisher,
		enrollment.Config{Roots: map[string]string{publisher.KeyID: base64.StdEncoding.EncodeToString(raw)}}
}

func TestSupportStatusPolicyInstallUsesExistingDistinctTrustAndInstalledAuthority(t *testing.T) {
	for _, change := range []string{"valid", "missing-authority", "missing-config", "missing-key", "wrong-policy-key", "shared-key", "missing-config-roots", "missing-policy-roots", "lost-head", "cancel-before", "cancel-during-head"} {
		t.Run(change, func(t *testing.T) {
			configuration, publisher, config := policyStartupFixture(t)
			originalKey, originalAuthority := publisher.Key, publisher.Configurations
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			calls := 0
			plan := &supportStatusPolicyStartup{head: func(ctx context.Context) (int64, error) {
				calls++
				if change == "cancel-during-head" {
					cancel()
				}
				if change == "lost-head" {
					return 0, errors.New("synthetic dependency detail")
				}
				return 7, nil
			}}
			switch change {
			case "missing-authority":
				publisher.Configurations = nil
			case "missing-config":
				configuration = nil
			case "missing-key":
				publisher.Key = nil
			case "wrong-policy-key":
				_, publisher, _ = policyStartupFixture(t)
			case "shared-key":
				configuration.config.Roots = config.Roots
			case "missing-config-roots":
				configuration.config.Roots = nil
			case "missing-policy-roots":
				config.Roots = nil
			case "cancel-before":
				cancel()
			}
			issuer, err := plan.install(ctx, publisher, configuration, config)
			if change == "valid" {
				if err != nil || issuer == nil || publisher.Key != originalKey || publisher.Configurations != originalAuthority || calls != 1 {
					t.Fatal("startup failed to preserve the real configured key/authority")
				}
			} else if err == nil || issuer != nil || err.Error() != identity.ErrInvalid.Error() {
				t.Fatal("invalid POLICY startup installed a usable issuer or leaked dependency text")
			}
			if (change == "missing-authority" || change == "missing-config" || change == "cancel-before") && calls != 0 {
				t.Fatal("invalid startup reached an external epoch read")
			}
		})
	}
}

type policyStepFixture func(context.Context, time.Time) (bool, error)

func (f policyStepFixture) RunOnce(ctx context.Context, now time.Time) (bool, error) {
	return f(ctx, now)
}

func TestSupportStatusPolicyStepUsesTrustedClockAndKeepsOwnBoundedContext(t *testing.T) {
	if runSupportStatusPolicyStep(nil, nil, nil) != nil {
		t.Fatal("off POLICY step depended on a clock or context")
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	parentDeadline, _ := ctx.Deadline()
	trusted := time.Unix(1800000000, 0)
	var stepContext context.Context
	var sequence []string
	clock := func(ctx context.Context, wall time.Time) (time.Time, error) {
		sequence = append(sequence, "clock")
		stepContext = ctx
		deadline, ok := ctx.Deadline()
		if !ok || !deadline.Equal(parentDeadline) || wall.IsZero() || !wall.Before(time.Now().Add(time.Second)) {
			t.Fatal("POLICY step extended the parent budget or did not use the ordinary wall clock")
		}
		return trusted, nil
	}
	runner := policyStepFixture(func(ctx context.Context, now time.Time) (bool, error) {
		sequence = append(sequence, "issuer")
		if ctx != stepContext || !now.Equal(trusted) {
			t.Fatal("POLICY used wall time or another transaction budget instead of the trusted publisher clock")
		}
		return false, nil
	})
	if runSupportStatusPolicyStep(ctx, runner, clock) != nil || strings.Join(sequence, ",") != "clock,issuer" || stepContext.Err() == nil {
		t.Fatal("one sequential no-work step changed its order, retried or retained a context")
	}
}

func TestSupportStatusPolicyStepFailureAndCancellationDoNotRetryOrLeakErrors(t *testing.T) {
	for _, failure := range []string{"clock", "issuer", "cancel-before", "cancel-clock", "cancel-issuer"} {
		t.Run(failure, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			clockCalls, issuerCalls := 0, 0
			if failure == "cancel-before" {
				cancel()
			}
			clock := func(ctx context.Context, _ time.Time) (time.Time, error) {
				clockCalls++
				deadline, ok := ctx.Deadline()
				if !ok || time.Until(deadline) <= 0 || time.Until(deadline) > 5*time.Second {
					t.Fatal("unbounded POLICY step")
				}
				if failure == "clock" {
					return time.Time{}, errors.New("synthetic private dependency detail")
				}
				if failure == "cancel-clock" {
					cancel()
				}
				return time.Unix(1800000000, 0), nil
			}
			runner := policyStepFixture(func(context.Context, time.Time) (bool, error) {
				issuerCalls++
				if failure == "issuer" {
					return false, errors.New("synthetic private dependency detail")
				}
				cancel()
				return true, nil
			})
			err := runSupportStatusPolicyStep(ctx, runner, clock)
			if err == nil || strings.Contains(err.Error(), "synthetic private") || clockCalls > 1 || issuerCalls > 1 {
				t.Fatal("failed POLICY step retried, leaked dependency detail or claimed a late success")
			}
			if failure == "cancel-before" && (clockCalls != 0 || issuerCalls != 0) ||
				(failure == "clock" || failure == "cancel-clock") && issuerCalls != 0 {
				t.Fatal("failed prerequisite admitted POLICY work")
			}
		})
	}
}
