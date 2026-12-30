package deviceprovisioning

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/localtrial"
)

func trialRouterRequest(now time.Time) enrollment.LocalTrialDeliveryRequest {
	digest := func(v string) string { return identity.Hash([]byte(v)) }
	return enrollment.LocalTrialDeliveryRequest{
		WitnessID: digest("witness"), TrialID: digest("trial"), TargetDevice: digest("target"),
		Owner: digest("owner"), KeyThumbprint: digest("thumbprint"), GrantHash: digest("grant"),
		ServiceAuthority: digest("service"), BaselineEnvelopeHash: digest("envelope"),
		BaselineContentHash: strings.Repeat("c", 64), AdminIntentHash: digest("intent"),
		SecurityEpoch: 2, SessionGeneration: 0, BaselinePolicyRevision: 1, BaselineActivationGeneration: 2,
		UntilMs: now.Add(30 * time.Second).UnixMilli(),
	}
}

func TestLocalTrialRouterRejectsInvalidInputsBeforeLookup(t *testing.T) {
	var uninstalled *LocalTrialRouter
	now := time.Unix(1_800_000_000, 0)
	req := trialRouterRequest(now)
	refuse := func(context.Context, string) (*LocalTrialDelivery, error) { t.Fatal("opened reader"); return nil, nil }
	for _, control := range []*ConfigurationControl{nil, {}, {ConfigurationRequestVersion: 2}} {
		for _, open := range []LocalTrialReaderFactory{nil, refuse} {
			if got, err := NewLocalTrialRouter(control, open); err == nil || got != nil {
				t.Fatal("missing declaration accepted")
			}
		}
	}
	if _, err := uninstalled.DeliverLocalTrial(t.Context(), req, now); err == nil {
		t.Fatal("uninstalled reader")
	}
	r := &LocalTrialRouter{open: refuse, lookup: func(context.Context, enrollment.LocalTrialDeliveryRequest, time.Time) (localTrialDestination, error) {
		t.Fatal("looked up invalid holder")
		return localTrialDestination{}, nil
	}}
	if fmt.Sprint(r) != "LocalTrialRouter([redacted])" || fmt.Sprintf("%#v", r) != r.String() {
		t.Fatal("format")
	}
	anyError := func(ctx context.Context, v enrollment.LocalTrialDeliveryRequest, at time.Time) {
		t.Helper()
		got, err := r.DeliverLocalTrial(ctx, v, at)
		if !errors.Is(err, enrollment.ErrDenied) || got.Candidate != nil || got.Permit != "" || got.UntilMs != 0 || got.Review != (enrollment.LocalTrialDeliveryReview{}) || got.Trial != (localtrial.Trial{}) {
			t.Fatal("invalid route returned data")
		}
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	anyError(canceled, req, now)
	anyError(t.Context(), req, time.UnixMilli(req.UntilMs))
	anyError(t.Context(), req, time.UnixMilli(0))
	anyError(t.Context(), req, time.UnixMilli(localtrial.MaxInteger))
	if !localTrialRouteRequest(req, now) {
		t.Fatal("fixture invalid")
	}
	for _, change := range []func(*enrollment.LocalTrialDeliveryRequest){
		func(v *enrollment.LocalTrialDeliveryRequest) { v.WitnessID += "=" },
		func(v *enrollment.LocalTrialDeliveryRequest) { v.TrialID = "" }, func(v *enrollment.LocalTrialDeliveryRequest) { v.TargetDevice = strings.Repeat("a", 23) },
		func(v *enrollment.LocalTrialDeliveryRequest) { v.TargetDevice = strings.Repeat("a", 65) }, func(v *enrollment.LocalTrialDeliveryRequest) { v.Owner = "" }, func(v *enrollment.LocalTrialDeliveryRequest) { v.KeyThumbprint = "invalid" },
		func(v *enrollment.LocalTrialDeliveryRequest) { v.GrantHash = "" }, func(v *enrollment.LocalTrialDeliveryRequest) { v.ServiceAuthority = "unknown" }, func(v *enrollment.LocalTrialDeliveryRequest) { v.BaselineEnvelopeHash = "!!" },
		func(v *enrollment.LocalTrialDeliveryRequest) { v.BaselineContentHash = strings.Repeat("C", 64) }, func(v *enrollment.LocalTrialDeliveryRequest) { v.AdminIntentHash = "" }, func(v *enrollment.LocalTrialDeliveryRequest) { v.SecurityEpoch = 0 },
		func(v *enrollment.LocalTrialDeliveryRequest) { v.SessionGeneration = -1 }, func(v *enrollment.LocalTrialDeliveryRequest) { v.BaselinePolicyRevision = 0 }, func(v *enrollment.LocalTrialDeliveryRequest) {
			v.BaselineActivationGeneration = localtrial.MaxInteger + 1
		},
		func(v *enrollment.LocalTrialDeliveryRequest) { v.UntilMs = localtrial.MaxInteger + 1 },
	} {
		v := req
		change(&v)
		anyError(t.Context(), v, now)
	}
	for _, size := range []int{24, 64} {
		v := req
		v.TargetDevice = strings.Repeat("u", size)
		if !localTrialRouteRequest(v, now) {
			t.Fatal("valid bound refused", size)
		}
	}
}

func TestLocalTrialRouterWaitsOnlyForTheOriginalCommittedStages(t *testing.T) {
	for _, test := range []struct {
		name           string
		lookups, opens int
		elapsed        time.Duration
	}{
		{"progress", 3, 1, 200 * time.Millisecond},
		{"permanent", 6, 0, 1700 * time.Millisecond},
		{"replaced", 2, 0, 50 * time.Millisecond},
		{"failure", 2, 0, 50 * time.Millisecond},
		{"extension", 2, 0, 50 * time.Millisecond},
		{"restriction", 2, 0, 50 * time.Millisecond},
		{"late", 2, 0, 2 * time.Second},
		{"cutoff", 1, 0, 40 * time.Millisecond},
		{"cancelled", 1, 0, 10 * time.Millisecond},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				now := time.Now()
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				req := trialRouterRequest(now)
				id := identity.Hash([]byte("exact admission"))
				n, opens := 0, 0
				lookup := func(in context.Context, v enrollment.LocalTrialDeliveryRequest, at time.Time) (localTrialDestination, error) {
					n++
					if in.Err() != nil || v != req || !at.Equal(time.Now()) {
						t.Fatal("stale or changed request")
					}
					d := localTrialDestination{id: id, untilMs: req.UntilMs - 100}
					if n == 1 {
						if test.name == "cutoff" {
							d.untilMs = now.Add(40 * time.Millisecond).UnixMilli()
						}
						if test.name == "cancelled" {
							time.AfterFunc(10*time.Millisecond, cancel)
						}
						return d, nil
					}
					d.ready = true
					switch test.name {
					case "progress":
						d.ready = n == 3
					case "permanent":
						d.ready = false
					case "replaced":
						d.id = identity.Hash([]byte("different admission"))
					case "failure":
						return d, errors.New("source error")
					case "extension":
						d.untilMs++
					case "restriction":
						d.untilMs--
					case "late":
						<-in.Done()
					default:
						t.Fatal("lookup after deadline")
					}
					return d, nil
				}
				open := func(in context.Context, admission string) (*LocalTrialDelivery, error) {
					opens++
					end, ok := in.Deadline()
					if !ok || end.Sub(now) != 10*time.Second || admission != id || in.Err() != nil {
						t.Fatal("wrong reader binding")
					}
					return nil, errors.New("publisher unavailable")
				}
				got, err := (&LocalTrialRouter{lookup: lookup, open: open}).DeliverLocalTrial(ctx, req, now)
				if err == nil || got.Candidate != nil || got.Permit != "" || n != test.lookups || opens != test.opens || time.Since(now) != test.elapsed {
					t.Fatal("unexpected attempts, deadline or response", n, opens, time.Since(now))
				}
			})
		})
	}
}

func TestLocalTrialRouterDropsPartialResponsesWithoutRetry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		now := time.Now()
		req := trialRouterRequest(now)
		id := identity.Hash([]byte("test admission"))
		for _, test := range []string{"nil-reader", "late-open", "source-error", "late-read", "bad-proof"} {
			opens, reads := 0, 0
			r := &LocalTrialRouter{
				lookup: func(context.Context, enrollment.LocalTrialDeliveryRequest, time.Time) (localTrialDestination, error) {
					return localTrialDestination{id: id, ready: true, untilMs: now.Add(5 * time.Second).UnixMilli()}, nil
				},
				open: func(ctx context.Context, s string) (*LocalTrialDelivery, error) {
					opens++
					deadline, ok := ctx.Deadline()
					if !ok || !deadline.Equal(now.Add(5*time.Second)) || s != id {
						t.Fatal("short authority not applied")
					}
					if test == "nil-reader" {
						return nil, nil
					}
					if test == "late-open" {
						<-ctx.Done()
					}
					return &LocalTrialDelivery{id: id, service: req.ServiceAuthority}, nil
				},
			}
			var seen []byte
			got, err := r.deliver(t.Context(), req, now, func(_ *LocalTrialDelivery, ctx context.Context, _ enrollment.LocalTrialDeliveryRequest, _ time.Time) (enrollment.LocalTrialDeliveryResult, error) {
				reads++
				if test == "late-read" {
					<-ctx.Done()
				}
				seen = []byte{17, 19}
				result := enrollment.LocalTrialDeliveryResult{Candidate: seen, Permit: "untrusted"}
				if test == "source-error" {
					return result, errors.New("private error")
				}
				return result, nil
			})
			if err != enrollment.ErrDenied || got.Candidate != nil || got.Permit != "" || opens != 1 {
				t.Fatal("replayed or exposed data", test)
			}
			if test == "nil-reader" || test == "late-open" {
				if reads != 0 {
					t.Fatal("late or nil reader called")
				}
			} else if reads != 1 || len(seen) != 2 || seen[0] != 0 || seen[1] != 0 {
				t.Fatal("candidate not erased on failure", test)
			}
			now = time.Now()
			req = trialRouterRequest(now)
		}
	})
}
