//go:build postgres

package deviceprovisioning

import (
	"bytes"
	"context"
	"database/sql"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
)

func TestRouteControlInspectionJoinsRestrictedAdmissionAcrossSeparateTLSOwner(t *testing.T) {
	f := newRouteControlFixture(t)
	if _, err := fixtureOwner.ExecContext(t.Context(), enrollment.RouteDiagnosticActivationReadSchema); err != nil {
		t.Fatal(err)
	}
	ownerStore, err := enrollment.NewStore(fixtureDevice, bytes.Repeat([]byte{83}, 32))
	if err != nil {
		t.Fatal(err)
	}
	base := f.now
	started := time.Now()
	current := func() time.Time { return base.Add(time.Since(started)) }
	clock := func(ctx context.Context) (time.Time, error) {
		if ctx.Err() != nil {
			return time.Time{}, ctx.Err()
		}
		return current(), nil
	}
	owner, err := enrollment.NewStoredRouteDiagnosticActivationVerifier(t.Context(), ownerStore, f.owner.base.epoch, clock, f.owner.base.issuer.PolicyRoots)
	if err != nil {
		t.Fatal("independent restricted enrollment preflight", err)
	}
	pki := newRouteActivationPKI(t)
	_, origin := startInspectionServer(t, pki, owner, owner, clock)
	client, err := NewRouteDiagnosticActivationInspectionClient(origin, pki.roots, pki.control, pki.serverPin)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if err = RouteDiagnosticControlSchemaAvailable(t.Context(), f.control.Store); err != nil {
		t.Fatal("restricted CONTROL preflight", err)
	}
	f.backend, err = NewRouteDiagnosticOperator(f.control.Store, f.owner.base.epoch, client, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	f.control.SupportRouteDiagnostic = f.backend
	// First CONTROL command has unknown count and a 60s TTL. The current
	// principal may still have 180s; only SQL creates the immutable admission.
	f.owner.request.TTLSeconds = 60
	f.now = current()
	first := routeControlView(t, f.call(t, f.operation(), f.owner.request))
	before := f.snapshot(t)
	if first.ExpiresAtMs-first.RequestedAtMs != 60000 || before.count != 1 || before.audits != 1 || before.until > first.ExpiresAtMs {
		t.Fatal("first CONTROL cutoff or lineage changed")
	}
	f.now = current()
	second := routeControlView(t, f.call(t, f.operation(), f.owner.request))
	after := f.snapshot(t)
	if first != second || !sameRouteAdmission(before, after) {
		t.Fatal("original receipt changed across inspection retry")
	}
}

func TestRouteControlInspectionSQLUsesOwnedClockEpochAndCommandCutoff(t *testing.T) {
	for _, mode := range []string{"valid", "command-expired", "settled-command-expired", "fresh-head", "future-floor", "canceled"} {
		t.Run(mode, func(t *testing.T) {
			f := newRouteActivationSQLFixture(t)
			known := f.evidence
			e := RouteDiagnosticActivationInspectionEvidence{Command: known.Command, Authority: known.Authority, EnvelopeHash: known.EnvelopeHash, Generation: known.Generation, ActivatedAtMs: known.ActivatedAtMs, OfflineUntilMs: known.OfflineUntilMs}
			e.Command.ExpiresAtMs = e.Command.RequestedAtMs + 60000
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			switch mode {
			case "command-expired":
				f.at = time.UnixMilli(e.Command.ExpiresAtMs)
			case "settled-command-expired":
				var calls atomic.Int32
				f.clock = func(context.Context) (time.Time, error) {
					if calls.Add(1) >= 3 {
						return time.UnixMilli(e.Command.ExpiresAtMs), nil
					}
					return f.current(), nil
				}
			case "fresh-head":
				var calls atomic.Int32
				f.head = func(context.Context) (int64, error) {
					n := f.owner.base.head.Load()
					if calls.Add(1) >= 4 {
						n++
					}
					return n, nil
				}
			case "future-floor":
				if _, err := fixtureOwner.ExecContext(ctx, `UPDATE identity_clock SET second=$1 WHERE id`, f.current().Unix()+10); err != nil {
					t.Fatal(err)
				}
			case "canceled":
				cancel()
			}
			live, err := f.verifier.InspectRouteDiagnosticActivation(ctx, e, f.current())
			if mode == "valid" {
				if err != nil || live.CheckCount != 1 || live.RouteRef != e.Command.RouteRef {
					t.Fatal("restricted inspection failed", err)
				}
			} else if err == nil {
				t.Fatal("stale inspection was accepted")
			}
			f.unchanged(t, 1, 0, 0)
		})
	}
}

func TestRouteControlInspectionStartupRejectsRawAndAlteredSQLCapabilities(t *testing.T) {
	for _, mode := range []string{"valid", "raw-wrapper", "raw-column", "overload", "missing-execute", "search-path", "foreign-role"} {
		t.Run(mode, func(t *testing.T) {
			f := newRouteControlFixture(t)
			q := ""
			undo := ""
			switch mode {
			case "raw-wrapper":
				q = `GRANT EXECUTE ON FUNCTION public.managed_support_route_control_candidate(text,text,text,bytea,text,bigint,bigint,bigint,bigint) TO syn443_control_api`
				undo = RouteDiagnosticControlSchema
			case "raw-column":
				q = `GRANT SELECT(floor) ON managed_support_status_device_floors TO syn443_control_api`
				undo = `REVOKE SELECT(floor) ON managed_support_status_device_floors FROM syn443_control_api`
			case "overload":
				q = `CREATE FUNCTION public.managed_support_route_control_candidate_projection(text) RETURNS boolean LANGUAGE sql AS $$SELECT true$$`
				undo = `DROP FUNCTION public.managed_support_route_control_candidate_projection(text)`
			case "missing-execute":
				q = `REVOKE EXECUTE ON FUNCTION public.managed_support_route_control_admit(text,text,text,bytea,text,bigint,bigint,bigint,bigint,bytea,text,integer,bigint,bigint,bigint) FROM syn443_control_api`
				undo = RouteDiagnosticControlSchema
			case "search-path":
				q = `ALTER FUNCTION public.managed_support_route_control_candidate_projection(text,text,text,bytea,text,bigint,bigint,bigint,bigint) SET search_path=public`
				undo = RouteDiagnosticControlSchema
			}
			if q != "" {
				if _, err := fixtureOwner.ExecContext(t.Context(), q); err != nil {
					t.Fatal(err)
				}
				defer func() {
					if _, err := fixtureOwner.Exec(undo); err != nil {
						t.Error("fixture restore", err)
					}
				}()
			}
			if mode == "foreign-role" {
				for _, db := range []*sql.DB{fixtureOwner, fixtureDevice, fixtureSigner, fixtureSourceWorker} {
					store, err := enrollment.NewStore(db, bytes.Repeat([]byte{91}, 32))
					if err != nil || RouteDiagnosticControlSchemaAvailable(t.Context(), store) == nil {
						t.Fatal("foreign role preflight accepted")
					}
				}
				return
			}
			err := RouteDiagnosticControlSchemaAvailable(t.Context(), f.control.Store)
			if mode == "valid" {
				if err != nil {
					t.Fatal("metadata-only CONTROL preflight failed", err)
				}
			} else if err == nil {
				t.Fatal("altered SQL capabilities accepted")
			}
		})
	}
}
