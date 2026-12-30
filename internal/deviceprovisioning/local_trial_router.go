package deviceprovisioning

import (
	"context"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/localtrial"
)

// LocalTrialReaderFactory opens the read side of one committed admission.
// The only locator it receives is a server-derived ID. It must not issue an
// approval or retain a request, session, candidate or signing capability.
type LocalTrialReaderFactory func(context.Context, string) (*LocalTrialDelivery, error)

type LocalTrialRouter struct {
	lookup func(context.Context, enrollment.LocalTrialDeliveryRequest, time.Time) (localTrialDestination, error)
	open   LocalTrialReaderFactory
}

var _ enrollment.LocalTrialDeliverySource = (*LocalTrialRouter)(nil)

func (*LocalTrialRouter) String() string     { return "LocalTrialRouter([redacted])" }
func (r *LocalTrialRouter) GoString() string { return r.String() }

// NewLocalTrialRouter requires one explicit preflight declaration. Redeclaring
// even the same control cannot silently reauthorize an installed router.
func NewLocalTrialRouter(c *ConfigurationControl, open LocalTrialReaderFactory) (*LocalTrialRouter, error) {
	if c == nil || !c.localTrialPreflight.matches(c) || open == nil {
		return nil, enrollment.ErrDenied
	}
	owner := c.localTrialPreflight
	return &LocalTrialRouter{open: open, lookup: func(ctx context.Context, req enrollment.LocalTrialDeliveryRequest, now time.Time) (localTrialDestination, error) {
		if c.localTrialPreflight != owner {
			return localTrialDestination{}, enrollment.ErrDenied
		}
		return c.resolveLocalTrial(ctx, req, now)
	}}, nil
}

// Pending is a valid committed stage, never a failed or missing lookup.
// Limit waiting across all reads, releasing SQL locks and connections before
// every pause. Do not retry the publisher, the compiler or any failed check.
func (r *LocalTrialRouter) locate(ctx context.Context, req enrollment.LocalTrialDeliveryRequest, started, now time.Time) (localTrialDestination, error) {
	var zero localTrialDestination
	current := func() time.Time { return now.Add(time.Since(started)) }
	first, err := r.lookup(ctx, req, current())
	if err != nil || ctx.Err() != nil || !archiveAdmissionDigest(first.id) || first.untilMs > req.UntilMs || first.untilMs <= current().UnixMilli() {
		return zero, enrollment.ErrDenied
	}
	if first.ready {
		return first, nil
	}
	waitUntil := started.Add(min(2*time.Second, time.UnixMilli(first.untilMs).Sub(now)))
	wait, stop := context.WithDeadline(ctx, waitUntil)
	defer stop()
	for _, ms := range [...]int{50, 150, 300, 500, 700} {
		timer := time.NewTimer(time.Duration(ms) * time.Millisecond)
		select {
		case <-wait.Done():
			timer.Stop()
			return zero, enrollment.ErrDenied
		case <-timer.C:
		}
		if wait.Err() != nil || !time.Now().Before(waitUntil) {
			return zero, enrollment.ErrDenied
		}
		next, err := r.lookup(wait, req, current())
		if err != nil || wait.Err() != nil || !time.Now().Before(waitUntil) || next.id != first.id ||
			next.untilMs != first.untilMs || current().UnixMilli() >= first.untilMs {
			return zero, enrollment.ErrDenied
		}
		if next.ready {
			return next, nil
		}
	}
	return zero, enrollment.ErrUnavailable
}

func (r *LocalTrialRouter) DeliverLocalTrial(ctx context.Context, req enrollment.LocalTrialDeliveryRequest, now time.Time) (enrollment.LocalTrialDeliveryResult, error) {
	return r.deliver(ctx, req, now, (*LocalTrialDelivery).DeliverLocalTrial)
}

func (r *LocalTrialRouter) deliver(ctx context.Context, req enrollment.LocalTrialDeliveryRequest, now time.Time,
	read func(*LocalTrialDelivery, context.Context, enrollment.LocalTrialDeliveryRequest, time.Time) (enrollment.LocalTrialDeliveryResult, error)) (enrollment.LocalTrialDeliveryResult, error) {
	var zero enrollment.LocalTrialDeliveryResult
	started := time.Now()
	if r == nil || r.open == nil || r.lookup == nil || read == nil || ctx == nil || ctx.Err() != nil || !localTrialRouteRequest(req, now) {
		return zero, enrollment.ErrDenied
	}
	current := func() time.Time { return now.Add(time.Since(started)) }
	limit := started.Add(min(10*time.Second, time.UnixMilli(req.UntilMs).Sub(now)))
	step, stop := context.WithDeadline(ctx, limit)
	defer stop()
	dst, err := r.locate(step, req, started, now)
	if err != nil {
		return zero, err
	}
	expire := started.Add(time.UnixMilli(dst.untilMs).Sub(now))
	bound, cancel := context.WithDeadline(step, expire)
	defer cancel()
	live := func() bool {
		return bound.Err() == nil && time.Now().Before(limit) && current().UnixMilli() < dst.untilMs
	}
	if !live() {
		return zero, enrollment.ErrDenied
	}
	reader, err := r.open(bound, dst.id)
	if err != nil || reader == nil || reader.id != dst.id || reader.service != req.ServiceAuthority || !live() {
		return zero, enrollment.ErrDenied
	}
	got, err := read(reader, bound, req, current())
	delivered := false
	defer func() {
		if !delivered {
			clear(got.Candidate)
		}
	}()
	if err != nil || !live() || got.Review.AdmissionID != dst.id || got.Review.AdminIntentHash != req.AdminIntentHash ||
		got.Trial.TrialID != req.TrialID || got.Trial.ServiceAuthority != req.ServiceAuthority ||
		got.Permit == "" || len(got.Permit) > localtrial.MaxSignedBytes || got.UntilMs <= current().UnixMilli() ||
		got.UntilMs > min(req.UntilMs, got.Trial.TrialUntilMs) || localtrial.MatchCompiledCandidate(got.Trial, got.Candidate) != nil {
		return zero, enrollment.ErrDenied
	}
	// No cached locator or approval can substitute for the live admission
	// fence. Enrollment rechecks holder, permit and bootstrap after this.
	got.UntilMs = min(got.UntilMs, dst.untilMs)
	last, err := r.lookup(bound, req, current())
	if err != nil || last != dst || !live() || current().UnixMilli() >= got.UntilMs {
		return zero, enrollment.ErrDenied
	}
	delivered = true
	return got, nil
}
