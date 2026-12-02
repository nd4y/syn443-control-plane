//go:build postgres

package deviceprovisioning

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/configuration"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/nd4y/syn443-control-plane/internal/routecheck"
	"github.com/nd4y/syn443-control-plane/internal/subscriptions"
	"github.com/nd4y/syn443-control-plane/internal/supportdiagnostic/contract"
	"github.com/nd4y/syn443-control-plane/internal/supportdiagnosticstore"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusauthority"
)

type routeStorageGuard func(context.Context, *sql.Tx, supportdiagnosticstore.Check, time.Time) (int64, error)

func (f routeStorageGuard) Revalidate(ctx context.Context, tx *sql.Tx, c supportdiagnosticstore.Check, at time.Time) (int64, error) {
	return f(ctx, tx, c, at)
}

type routeStorageFixture struct {
	base           *statusBoundFixture
	store          *supportdiagnosticstore.Store
	opener         *enrollment.Store
	guard          routeStorageGuard
	command        contract.Command
	request        contract.Request
	result         contract.Result
	now            time.Time
	callerUntil    atomic.Int64
	expectedResult atomic.Value
}

func routeStoreWire(v any) []byte {
	raw, _ := json.Marshal(v)
	canonical, _ := policy.Canonical(raw)
	return canonical
}
func newRouteStorageFixture(t *testing.T) *routeStorageFixture {
	t.Helper()
	// This fixture also feeds the real enrollment DEVICE path, whose opaque
	// identity IDs have the ordinary 24..128 byte minimum. Keep legacy status
	// fixture IDs unchanged and use a valid synthetic device here.
	base := newStatusBoundFixture(t, "route-diagnostic-device-0001")
	if _, err := fixtureOwner.Exec(supportdiagnosticstore.Schema); err != nil {
		t.Fatal("explicit owner route storage schema", err)
	}
	f := &routeStorageFixture{base: base, now: base.now}
	var err error
	f.opener, err = enrollment.NewStore(fixtureOwner, bytes.Repeat([]byte{83}, 32))
	if err != nil {
		t.Fatal(err)
	}
	profile := &routecheck.Profile{SchemaVersion: 2, ID: "synthetic-storage-check", Revision: 4, DeadlineMs: 9000,
		Leaves: []routecheck.Leaf{{ID: "connect", Check: routecheck.Check{Method: "tcp", Target: "health.example.invalid:443"}}}, Gates: []string{}, Stages: []routecheck.Expr{{Leaf: "connect"}}}
	network := configuration.NetworkPlan{SchemaVersion: 1, Graph: configuration.Graph{Profiles: map[string]configuration.ProfileReference{}, Chains: map[string]configuration.Chain{}, Balancers: map[string]configuration.Balancer{}, Final: "direct"},
		Network:    configuration.NetworkSettings{SchemaVersion: 1, RequiredNetworks: []string{"tcp"}, DNSFinal: "system", DNSStrategy: "prefer_ipv4", RouteChecks: []configuration.OutboundCheckPlan{{Outbound: "direct", Required: true, Profile: profile}}},
		Activation: policy.Gate{TimeoutSeconds: 30, Checks: []policy.Check{{ID: "internet", Type: "https_204", Target: "https://health.example.invalid/", Required: true}}}}
	engine, err := configuration.CompileNetworkPlan(t.Context(), network, func(configuration.ProfileReference) (subscriptions.Profile, error) {
		t.Fatal("unexpected external fixture source")
		return subscriptions.Profile{}, configuration.ErrInvalid
	})
	if err != nil {
		t.Fatal(err)
	}
	// The actual authority floor comes from an independent monotonic sequence;
	// TRUNCATE ... RESTART IDENTITY does not reset it between disposable cases.
	// Keep that floor intact and issue a fixture revision at or above it.
	payload := policy.Payload{SchemaVersion: 2, Operation: "configure", Revision: max(int64(13), base.command.RevocationFloor), SecurityEpoch: base.command.SecurityEpoch, RevocationFloor: base.command.RevocationFloor,
		TargetDevice: base.command.TargetDevice, KeyThumbprint: base.command.KeyThumbprint, Audience: "syn443-device", IssuedAtMs: base.now.UnixMilli(), NotBeforeMs: base.now.UnixMilli(), RefreshAfterMs: base.now.Add(time.Minute).UnixMilli(), OfflineUntilMs: base.now.Add(time.Hour).UnixMilli(),
		RequiredCapabilities: []string{"engine-config.v1", "tun.lease.v1", "policy.keybound.v2", "route.health.v1", policy.RouteCheckPlanV2}, AlgorithmRevision: policy.BaselineAlgorithm, ContentHash: engine.ContentHash, EngineConfigB64: base64.RawURLEncoding.EncodeToString(engine.EngineConfig), Activation: engine.Activation}
	if err := payload.Validate(base.now); err != nil {
		t.Fatal("synthetic route publication preflight", err)
	}
	raw, _ := json.Marshal(payload)
	signed, err := policy.Sign(raw, base.issuer.PolicyKeyID, base.issuer.PolicyKey, payload.TargetDevice, payload.Revision, base.now)
	if err != nil {
		t.Fatal(err)
	}
	sealed := f.opener.Seal([]byte(signed), "publication/v1/"+payload.TargetDevice+"/"+strconv.FormatInt(payload.Revision, 10))
	if _, err = fixtureOwner.Exec(`UPDATE identity_devices SET publication=$2,revision=$3,offline_until=$4,publication_grant_hash=(SELECT grant_hash FROM identity_accounts WHERE owner=identity_devices.owner) WHERE id=$1`, payload.TargetDevice, sealed, payload.Revision, payload.OfflineUntilMs/1000); err != nil {
		t.Fatal("real encrypted publication", err)
	}
	if _, err = fixtureOwner.Exec(`INSERT INTO identity_policy_activation(device,policy_revision,envelope_hash,activation_generation,outcome,active_policy_revision,received_at_ms) VALUES($1,$2,$3,1,'committed',$2,$4)`, payload.TargetDevice, payload.Revision, identity.Hash([]byte(signed)), base.now.UnixMilli()); err != nil {
		t.Fatal("actual active policy record", err)
	}
	f.request = contract.Request{SchemaVersion: 1, Action: contract.Action, TargetDevice: payload.TargetDevice, TTLSeconds: 300, RouteRef: contract.RouteReference{PolicyRevision: payload.Revision, ContentHash: payload.ContentHash, OutboundTag: "direct", ProfileID: profile.ID, ProfileRevision: profile.Revision}}
	id, err := supportdiagnosticstore.CommandID(base.actor, "route-request-0001")
	if err != nil {
		t.Fatal(err)
	}
	f.command = contract.Command{SchemaVersion: 1, Action: contract.Action, CommandID: id, TargetDevice: payload.TargetDevice, KeyThumbprint: payload.KeyThumbprint, AuthorizationBinding: base.command.AuthorizationBinding,
		SecurityEpoch: payload.SecurityEpoch, RevocationFloor: payload.RevocationFloor, RequestedAtMs: base.now.UnixMilli(), ExpiresAtMs: base.now.Add(300 * time.Second).UnixMilli(), RouteRef: f.request.RouteRef}
	if _, err = fixtureOwner.Exec(`INSERT INTO catalog_acl(actor,action,target_kind,target_id,expires) VALUES($1,'support.route-diagnostic.request','device',$2,$3)`, base.actor, payload.TargetDevice, base.now.Add(time.Hour).Unix()); err != nil {
		t.Fatal(err)
	}
	f.callerUntil.Store(base.now.Add(time.Hour).UnixMilli())
	f.expectedResult.Store("")
	f.guard = func(ctx context.Context, tx *sql.Tx, c supportdiagnosticstore.Check, at time.Time) (int64, error) {
		// Only authenticated admission/MFA and exact device DPoP are synthetic
		// here. Actual account/device/ACL/epoch/floor/activation/signature checks
		// are performed by the owner store against real PostgreSQL rows.
		if c.RequestedBy != base.actor || c.Command.TargetDevice != f.command.TargetDevice || len(c.InputHash) != 43 {
			return 0, supportdiagnosticstore.ErrDenied
		}
		var value string
		if tx.QueryRowContext(ctx, `SELECT owner FROM identity_accounts WHERE owner=$1 FOR SHARE`, base.owner).Scan(&value) != nil {
			return 0, supportdiagnosticstore.ErrDenied
		}
		if tx.QueryRowContext(ctx, `SELECT id FROM identity_devices WHERE id=$1 FOR SHARE`, c.Command.TargetDevice).Scan(&value) != nil {
			return 0, supportdiagnosticstore.ErrDenied
		}
		switch c.Stage {
		case contract.RequestGrant, "support.route-diagnostic.cancel":
			if c.Actor != base.actor {
				return 0, supportdiagnosticstore.ErrDenied
			}
		case "support.route-diagnostic.approve", "support.route-diagnostic.issue":
			if c.Actor != "" {
				return 0, supportdiagnosticstore.ErrDenied
			}
		case "support.route-diagnostic.deliver", "support.route-diagnostic.result.accept":
			var live bool
			var key string
			if c.Actor != c.Command.TargetDevice || tx.QueryRowContext(ctx, `SELECT session_live,session_key FROM support_status_fixture_authority WHERE device=$1 FOR SHARE`, c.Command.TargetDevice).Scan(&live, &key) != nil || !live || key != c.Command.KeyThumbprint {
				return 0, supportdiagnosticstore.ErrDenied
			}
			if c.Stage == "support.route-diagnostic.result.accept" && (c.ResultInputHash == "" || c.ResultInputHash != f.expectedResult.Load().(string) || c.ResultInputHash == c.InputHash) {
				return 0, supportdiagnosticstore.ErrDenied
			}
		default:
			return 0, supportdiagnosticstore.ErrDenied
		}
		until := f.callerUntil.Load()
		if at.UnixMilli() >= until {
			return 0, supportdiagnosticstore.ErrDenied
		}
		return until, nil
	}
	f.resetStore(t, fixtureOwner, f.base.epoch)
	hash, _ := contract.CommandHash(f.command)
	f.result = contract.Result{SchemaVersion: 1, Action: contract.Action, CommandID: id, RequestHash: hash, PermitHash: identity.Hash([]byte("synthetic unissued route permit")), Outcome: "TRUE", Checks: []contract.CheckResult{{Outcome: "TRUE", Code: "ok"}}}
	return f
}
func (f *routeStorageFixture) resetStore(t *testing.T, db *sql.DB, head supportstatusauthority.EpochHead) {
	t.Helper()
	var err error
	f.store, err = supportdiagnosticstore.New(db, f.guard, head, f.opener, f.base.issuer.ConfigRoots, f.base.issuer.PolicyRoots, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
}
func (f *routeStorageFixture) advance(t *testing.T) {
	t.Helper()
	var at int64
	if err := fixtureOwner.QueryRow(`SELECT GREATEST(c.created_at_ms,COALESCE(a.approved_at_ms,0),COALESCE(p.issued_at_ms,0),COALESCE(d.delivered_at_ms,0),COALESCE(r.accepted_at_ms,0))
 FROM managed_support_route_diagnostic_commands c LEFT JOIN managed_support_route_diagnostic_approvals a ON a.command_id=c.id LEFT JOIN managed_support_route_diagnostic_permits p ON p.command_id=c.id
 LEFT JOIN managed_support_route_diagnostic_deliveries d ON d.command_id=c.id LEFT JOIN managed_support_route_diagnostic_results r ON r.command_id=c.id WHERE c.id=$1`, f.command.CommandID).Scan(&at); err != nil {
		t.Fatal(err)
	}
	f.now = time.UnixMilli(max(f.now.UnixMilli(), at) + 1000)
}
func (f *routeStorageFixture) create(t *testing.T) {
	t.Helper()
	if _, err := f.store.Create(t.Context(), f.base.actor, "route-request-0001", routeStoreWire(f.request), f.command, f.now); err != nil {
		t.Fatal("first owner create", err)
	}
	f.advance(t)
}
func (f *routeStorageFixture) approve(t *testing.T) string {
	t.Helper()
	v, err := f.store.Approve(t.Context(), f.command.CommandID, supportdiagnosticstore.Signer{KeyID: "config-test", Key: f.base.configKey}, f.now)
	if err != nil {
		t.Fatal("first real CONFIG", err)
	}
	f.advance(t)
	return v
}
func (f *routeStorageFixture) issue(t *testing.T) contract.DeviceOffer {
	t.Helper()
	v, err := f.store.Issue(t.Context(), f.command.CommandID, supportdiagnosticstore.Signer{KeyID: f.base.issuer.PolicyKeyID, Key: f.base.issuer.PolicyKey}, f.now)
	if err != nil {
		t.Fatal("first real POLICY", err)
	}
	f.result.PermitHash = identity.Hash([]byte(v.Permit))
	f.advance(t)
	return v
}
func (f *routeStorageFixture) deliver(t *testing.T) contract.DeviceOffer {
	t.Helper()
	v, err := f.store.Deliver(t.Context(), f.command.TargetDevice, f.command.CommandID, f.now)
	if err != nil {
		t.Fatal("first owner delivery", err)
	}
	f.advance(t)
	return v
}
func (f *routeStorageFixture) accept(ctx context.Context, raw []byte, at time.Time) (contract.DeviceReceipt, error) {
	f.expectedResult.Store(identity.Hash(raw))
	return f.store.Accept(ctx, f.command.TargetDevice, f.command.CommandID, raw, at)
}

type routeStorageSnapshot struct {
	Commands, Approvals, Permits, Deliveries, Results, Audits int
	State                                                     string
}

func (f *routeStorageFixture) snapshot(t *testing.T) routeStorageSnapshot {
	t.Helper()
	var s routeStorageSnapshot
	if err := fixtureOwner.QueryRow(`SELECT (SELECT count(*) FROM managed_support_route_diagnostic_commands),(SELECT count(*) FROM managed_support_route_diagnostic_approvals),
 (SELECT count(*) FROM managed_support_route_diagnostic_permits),(SELECT count(*) FROM managed_support_route_diagnostic_deliveries),(SELECT count(*) FROM managed_support_route_diagnostic_results),
 (SELECT count(*) FROM catalog_audit WHERE action LIKE 'support.route-diagnostic.%'),COALESCE((SELECT state FROM managed_support_route_diagnostic_commands WHERE id=$1),'')`, f.command.CommandID).
		Scan(&s.Commands, &s.Approvals, &s.Permits, &s.Deliveries, &s.Results, &s.Audits, &s.State); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestRouteDiagnosticStorageFirstChainAndExactNoSignerRetry(t *testing.T) {
	f := newRouteStorageFixture(t)
	f.create(t)
	firstConfig := f.approve(t)
	if got, err := f.store.Approve(t.Context(), f.command.CommandID, supportdiagnosticstore.Signer{}, f.now); err != nil || got != firstConfig {
		t.Fatal("CONFIG retry needed signer or changed bytes", err)
	}
	first := f.issue(t)
	if got, err := f.store.Issue(t.Context(), f.command.CommandID, supportdiagnosticstore.Signer{}, f.now); err != nil || got != first {
		t.Fatal("POLICY retry needed signer or changed bytes", err)
	}
	raw := append([]byte(" \n"), routeStoreWire(f.result)...)
	if _, err := f.accept(t.Context(), raw, f.now); err == nil {
		t.Fatal("result accepted before delivered command")
	}
	if offered := f.deliver(t); offered != first {
		t.Fatal("portable first offer changed")
	}
	receipt, err := f.accept(t.Context(), raw, f.now)
	if err != nil || receipt.ResultHash != identity.Hash(raw) {
		t.Fatal("first exact result", err)
	}
	f.advance(t)
	var original, wire []byte
	if err = fixtureOwner.QueryRow(`SELECT result,receipt FROM managed_support_route_diagnostic_results WHERE command_id=$1`, f.command.CommandID).Scan(&original, &wire); err != nil || !bytes.Equal(original, raw) || !bytes.Equal(wire, routeStoreWire(receipt)) {
		t.Fatal("immutable original result/receipt", err)
	}
	if got, err := f.accept(t.Context(), raw, f.now); err != nil || got != receipt {
		t.Fatal("exact live retry changed first receipt", err)
	}
	before := f.snapshot(t)
	if _, err = f.accept(t.Context(), routeStoreWire(f.result), f.now); !errors.Is(err, supportdiagnosticstore.ErrConflict) {
		t.Fatal("same JSON different bytes did not conflict", err)
	}
	if before != f.snapshot(t) {
		t.Fatal("conflict mutated first state/audit")
	}
}

func TestRouteDiagnosticStorageRequiresExactGrantAndActiveSignedAssignment(t *testing.T) {
	for _, change := range []string{"no-exact-grant", "missing-activation", "wrong-active-revision", "wrong-profile", "wrong-content", "wrong-ciphertext", "short-authority", "foreign-CONFIG", "foreign-POLICY"} {
		t.Run(change, func(t *testing.T) {
			f := newRouteStorageFixture(t)
			var err error
			switch change {
			case "no-exact-grant":
				_, err = fixtureOwner.Exec(`DELETE FROM catalog_acl WHERE action='support.route-diagnostic.request'`)
			case "missing-activation":
				_, err = fixtureOwner.Exec(`DELETE FROM identity_policy_activation WHERE device=$1`, f.command.TargetDevice)
			case "wrong-active-revision":
				_, err = fixtureOwner.Exec(`UPDATE identity_devices SET revision=revision+1 WHERE id=$1`, f.command.TargetDevice)
			case "wrong-profile":
				f.command.RouteRef.ProfileRevision++
				f.request.RouteRef = f.command.RouteRef
			case "wrong-content":
				f.command.RouteRef.ContentHash = archiveDeviceStoreHash([]byte("synthetic other signed content"))
				f.request.RouteRef = f.command.RouteRef
			case "wrong-ciphertext":
				_, err = fixtureOwner.Exec(`UPDATE identity_devices SET publication=set_byte(publication,octet_length(publication)-1,get_byte(publication,octet_length(publication)-1)#1) WHERE id=$1`, f.command.TargetDevice)
			case "short-authority":
				f.callerUntil.Store(f.now.Add(30 * time.Second).UnixMilli())
			case "foreign-CONFIG":
				f.create(t)
				before := f.snapshot(t)
				_, err = f.store.Approve(t.Context(), f.command.CommandID, supportdiagnosticstore.Signer{KeyID: "config-test", Key: f.base.issuer.PolicyKey}, f.now)
				if err == nil || before != f.snapshot(t) {
					t.Fatal("foreign CONFIG signer accepted")
				}
				return
			case "foreign-POLICY":
				f.create(t)
				f.approve(t)
				before := f.snapshot(t)
				_, err = f.store.Issue(t.Context(), f.command.CommandID, supportdiagnosticstore.Signer{KeyID: f.base.issuer.PolicyKeyID, Key: f.base.configKey}, f.now)
				if err == nil || before != f.snapshot(t) {
					t.Fatal("CONFIG point used as POLICY signer")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, err = f.store.Create(t.Context(), f.base.actor, "route-request-0001", routeStoreWire(f.request), f.command, f.now); err == nil {
				t.Fatal("unassigned or unauthorised route stored")
			}
			if got := f.snapshot(t); got.Commands != 0 || got.Audits != 0 {
				t.Fatal("rejected create mutated custody")
			}
		})
	}
}

func TestRouteDiagnosticStorageRevocationRegrantAndPolicyFence(t *testing.T) {
	for _, change := range []string{"regrant", "epoch", "floor", "inactive", "policy-superseded", "session-revoked"} {
		t.Run(change, func(t *testing.T) {
			f := newRouteStorageFixture(t)
			f.create(t)
			f.approve(t)
			f.issue(t)
			before := f.snapshot(t)
			var err error
			switch change {
			case "regrant":
				_, err = fixtureOwner.Exec(`DELETE FROM catalog_acl WHERE action='support.route-diagnostic.request'`)
				if err == nil {
					_, err = fixtureOwner.Exec(`INSERT INTO catalog_acl(actor,action,target_kind,target_id,expires) VALUES($1,'support.route-diagnostic.request','device',$2,$3)`, f.base.actor, f.command.TargetDevice, f.now.Add(time.Hour).Unix())
				}
			case "epoch":
				f.base.head.Add(1)
			case "floor":
				_, err = fixtureOwner.Exec(`UPDATE managed_support_status_device_floors SET floor=floor+1 WHERE device=$1`, f.command.TargetDevice)
			case "inactive":
				_, err = fixtureOwner.Exec(`UPDATE identity_devices SET active=false WHERE id=$1`, f.command.TargetDevice)
			case "policy-superseded":
				_, err = fixtureOwner.Exec(`UPDATE identity_devices SET revision=revision+1 WHERE id=$1`, f.command.TargetDevice)
			case "session-revoked":
				_, err = fixtureOwner.Exec(`UPDATE support_status_fixture_authority SET session_live=false WHERE device=$1`, f.command.TargetDevice)
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, err = f.store.Deliver(t.Context(), f.command.TargetDevice, f.command.CommandID, f.now); err == nil {
				t.Fatal("obsolete authorization delivered offer")
			}
			if f.snapshot(t) != before {
				t.Fatal("revoked path changed immutable storage")
			}
		})
	}
}

func TestRouteDiagnosticStoragePendingCapAndImmutableRequestRetry(t *testing.T) {
	f := newRouteStorageFixture(t)
	f.create(t)
	first := f.snapshot(t)
	if _, err := f.store.Create(t.Context(), f.base.actor, "route-request-0001", routeStoreWire(f.request), f.command, f.now); err != nil {
		t.Fatal("exact retry counted as new slot", err)
	}
	other := f.command
	other.CommandID, _ = supportdiagnosticstore.CommandID(f.base.actor, "route-request-0002")
	if _, err := f.store.Create(t.Context(), f.base.actor, "route-request-0002", routeStoreWire(f.request), other, f.now); !errors.Is(err, supportdiagnosticstore.ErrConflict) {
		t.Fatal("second pending slot admitted", err)
	}
	if got := f.snapshot(t); got.Commands != first.Commands {
		t.Fatal("capacity conflict wrote command")
	}
	changed := f.command
	changed.ExpiresAtMs += 1000
	input := f.request
	input.TTLSeconds++
	if _, err := f.store.Create(t.Context(), f.base.actor, "route-request-0001", routeStoreWire(input), changed, f.now); !errors.Is(err, supportdiagnosticstore.ErrConflict) {
		t.Fatal("request ID adopted new TTL", err)
	}
	if _, err := f.store.Cancel(t.Context(), f.base.actor, f.command.CommandID, f.now); err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.Create(t.Context(), f.base.actor, "route-request-0002", routeStoreWire(f.request), other, f.now); err != nil {
		t.Fatal("canceled slot not reusable", err)
	}
}

func TestRouteDiagnosticStorageConcurrentAdmissionAndTerminalSerialization(t *testing.T) {
	t.Run("pending", func(t *testing.T) {
		f := newRouteStorageFixture(t)
		holder, err := fixtureOwner.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer holder.Rollback()
		if _, err = holder.Exec(`SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "support-route-diagnostic/device/"+f.command.TargetDevice); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 2)
		for _, id := range []string{"route-request-0001", "route-request-0002"} {
			c := f.command
			c.CommandID, _ = supportdiagnosticstore.CommandID(f.base.actor, id)
			go func(id string, c contract.Command) {
				_, err := f.store.Create(t.Context(), f.base.actor, id, routeStoreWire(f.request), c, f.now)
				done <- err
			}(id, c)
		}
		routeStorageWait(t, 2)
		if err = holder.Rollback(); err != nil {
			t.Fatal(err)
		}
		a, b := <-done, <-done
		if (a == nil) == (b == nil) || a != nil && !errors.Is(a, supportdiagnosticstore.ErrConflict) || b != nil && !errors.Is(b, supportdiagnosticstore.ErrConflict) {
			t.Fatal("pending creates did not serialize", a, b)
		}
		if f.snapshot(t).Commands != 1 {
			t.Fatal("not exactly one pending command")
		}
	})
	t.Run("result-cancel", func(t *testing.T) {
		f := newRouteStorageFixture(t)
		f.create(t)
		f.approve(t)
		f.issue(t)
		f.deliver(t)
		holder, err := fixtureOwner.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer holder.Rollback()
		if _, err = holder.Exec(`SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "support-route-diagnostic/"+f.command.CommandID); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 2)
		raw := routeStoreWire(f.result)
		f.expectedResult.Store(identity.Hash(raw))
		go func() {
			_, e := f.store.Accept(t.Context(), f.command.TargetDevice, f.command.CommandID, raw, f.now)
			done <- e
		}()
		go func() { _, e := f.store.Cancel(t.Context(), f.base.actor, f.command.CommandID, f.now); done <- e }()
		routeStorageWait(t, 2)
		if err = holder.Rollback(); err != nil {
			t.Fatal(err)
		}
		a, b := <-done, <-done
		if (a == nil) == (b == nil) {
			t.Fatal("terminal race did not settle one result", a, b)
		}
		s := f.snapshot(t)
		if s.State != "completed" && s.State != "canceled" || s.Results > 1 {
			t.Fatal("invalid settled state")
		}
	})
}
func routeStorageWait(t *testing.T, want int) {
	t.Helper()
	until := time.Now().Add(2 * time.Second)
	for {
		var n int
		if err := fixtureOwner.QueryRow(`SELECT count(*) FROM pg_stat_activity WHERE wait_event='advisory' AND query LIKE '%pg_advisory_xact_lock%'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n >= want {
			return
		}
		if time.Now().After(until) {
			t.Fatal("expected actual advisory lock waiter")
		}
	}
}

func TestRouteDiagnosticStorageAuditFailureRollsBackEveryStage(t *testing.T) {
	for _, stage := range []string{contract.RequestGrant, "support.route-diagnostic.approve", "support.route-diagnostic.issue", "support.route-diagnostic.deliver", "support.route-diagnostic.result.accept", "support.route-diagnostic.cancel"} {
		t.Run(stage, func(t *testing.T) {
			f := newRouteStorageFixture(t)
			if stage != contract.RequestGrant {
				f.create(t)
			}
			if stage == "support.route-diagnostic.issue" || stage == "support.route-diagnostic.deliver" || stage == "support.route-diagnostic.result.accept" {
				f.approve(t)
			}
			if stage == "support.route-diagnostic.deliver" || stage == "support.route-diagnostic.result.accept" {
				f.issue(t)
			}
			if stage == "support.route-diagnostic.result.accept" {
				f.deliver(t)
			}
			before := f.snapshot(t)
			if _, err := fixtureOwner.Exec(`CREATE FUNCTION synthetic_route_audit_drop() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.action=TG_ARGV[0] THEN RETURN NULL; END IF; RETURN NEW; END$$`); err != nil {
				t.Fatal(err)
			}
			// Values are this closed source list, never external SQL interpolation.
			if _, err := fixtureOwner.Exec(`CREATE TRIGGER synthetic_route_audit_drop BEFORE INSERT ON catalog_audit FOR EACH ROW EXECUTE FUNCTION synthetic_route_audit_drop('` + stage + `')`); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if _, err := fixtureOwner.Exec(`DROP TRIGGER synthetic_route_audit_drop ON catalog_audit;DROP FUNCTION synthetic_route_audit_drop()`); err != nil {
					t.Error(err)
				}
			})
			var err error
			switch stage {
			case contract.RequestGrant:
				_, err = f.store.Create(t.Context(), f.base.actor, "route-request-0001", routeStoreWire(f.request), f.command, f.now)
			case "support.route-diagnostic.approve":
				_, err = f.store.Approve(t.Context(), f.command.CommandID, supportdiagnosticstore.Signer{KeyID: "config-test", Key: f.base.configKey}, f.now)
			case "support.route-diagnostic.issue":
				_, err = f.store.Issue(t.Context(), f.command.CommandID, supportdiagnosticstore.Signer{KeyID: f.base.issuer.PolicyKeyID, Key: f.base.issuer.PolicyKey}, f.now)
			case "support.route-diagnostic.deliver":
				_, err = f.store.Deliver(t.Context(), f.command.TargetDevice, f.command.CommandID, f.now)
			case "support.route-diagnostic.result.accept":
				_, err = f.accept(t.Context(), routeStoreWire(f.result), f.now)
			case "support.route-diagnostic.cancel":
				_, err = f.store.Cancel(t.Context(), f.base.actor, f.command.CommandID, f.now)
			}
			if !errors.Is(err, supportdiagnosticstore.ErrUnavailable) || before != f.snapshot(t) {
				t.Fatal("required audit failure did not roll back stage", err)
			}
		})
	}
}

func TestRouteDiagnosticStorageOwnerOnlyImmutableAndFirstAuditCustody(t *testing.T) {
	f := newRouteStorageFixture(t)
	if _, err := fixtureOwner.Exec(supportdiagnosticstore.Schema); err != nil {
		t.Fatal("owner schema replay", err)
	}
	for _, db := range []*sql.DB{fixtureDevice, fixtureControl, fixtureSigner, fixtureSourceWorker} {
		f.resetStore(t, db, f.base.epoch)
		if _, err := f.store.Create(t.Context(), f.base.actor, "route-request-0001", routeStoreWire(f.request), f.command, f.now); !errors.Is(err, supportdiagnosticstore.ErrDenied) {
			t.Fatal("runtime owner mutation accepted", err)
		}
		for _, table := range []string{"commands", "approvals", "permits", "deliveries", "results", "incarnations"} {
			// Closed fixture-owned table list, never a request identifier.
			if rows, err := db.Query(`SELECT * FROM managed_support_route_diagnostic_` + table); err == nil {
				rows.Close()
				t.Fatal("runtime raw read granted", table)
			}
		}
		var leaked bool
		if err := db.QueryRow(`SELECT has_sequence_privilege(current_user,'public.managed_support_route_diagnostic_incarnation_sequence','USAGE,UPDATE')
 OR has_function_privilege(current_user,'public.managed_support_route_diagnostic_incarnation()','EXECUTE')
 OR has_function_privilege(current_user,'public.managed_support_route_diagnostic_immutable()','EXECUTE')
 OR has_function_privilege(current_user,'public.managed_support_route_diagnostic_consistent()','EXECUTE')`).Scan(&leaked); err != nil || leaked {
			t.Fatal("runtime private sequence/function capability", err)
		}
	}
	f.resetStore(t, fixtureOwner, f.base.epoch)
	f.create(t)
	f.approve(t)
	f.issue(t)
	f.deliver(t)
	if _, err := f.accept(t.Context(), routeStoreWire(f.result), f.now); err != nil {
		t.Fatal(err)
	}
	f.advance(t)
	for _, query := range []string{`UPDATE managed_support_route_diagnostic_commands SET expires_at_ms=expires_at_ms+1000`, `UPDATE managed_support_route_diagnostic_approvals SET approval=approval`, `DELETE FROM managed_support_route_diagnostic_permits`, `UPDATE managed_support_route_diagnostic_deliveries SET offer=offer`, `UPDATE managed_support_route_diagnostic_results SET result=result`} {
		if _, err := fixtureOwner.Exec(query); err == nil {
			t.Fatal("first immutable row changed")
		}
	}
	before := f.snapshot(t)
	if _, err := fixtureOwner.Exec(`DELETE FROM catalog_audit WHERE action='support.route-diagnostic.issue'`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.accept(t.Context(), routeStoreWire(f.result), f.now); err == nil {
		t.Fatal("lost first audit replayed receipt")
	}
	after := f.snapshot(t)
	if after.Results != before.Results || after.Permits != before.Permits || after.Audits != before.Audits-1 {
		t.Fatal("broken lineage mutated first receipt")
	}
}

func TestRouteDiagnosticStorageLostReplyAndFreshPostCommitAuthority(t *testing.T) {
	for _, mode := range []string{"lost-reply", "regrant"} {
		t.Run(mode, func(t *testing.T) {
			f := newRouteStorageFixture(t)
			f.create(t)
			f.approve(t)
			var armed atomic.Bool
			head := func(ctx context.Context) (int64, error) {
				var count int
				if err := fixtureOwner.QueryRowContext(ctx, `SELECT count(*) FROM catalog_audit WHERE action='support.route-diagnostic.issue'`).Scan(&count); err != nil {
					return 0, err
				}
				if count == 1 && armed.CompareAndSwap(false, true) {
					if mode == "lost-reply" {
						return 0, errors.New("synthetic lost reply")
					}
					if _, err := fixtureOwner.ExecContext(ctx, `DELETE FROM catalog_acl WHERE action='support.route-diagnostic.request'`); err != nil {
						return 0, err
					}
					if _, err := fixtureOwner.ExecContext(ctx, `INSERT INTO catalog_acl(actor,action,target_kind,target_id,expires) VALUES($1,'support.route-diagnostic.request','device',$2,$3)`, f.base.actor, f.command.TargetDevice, f.now.Add(time.Hour).Unix()); err != nil {
						return 0, err
					}
				}
				return f.base.head.Load(), nil
			}
			f.resetStore(t, fixtureOwner, head)
			if _, err := f.store.Issue(t.Context(), f.command.CommandID, supportdiagnosticstore.Signer{KeyID: f.base.issuer.PolicyKeyID, Key: f.base.issuer.PolicyKey}, f.now); !errors.Is(err, supportdiagnosticstore.ErrUnavailable) {
				t.Fatal("late reply exposed first permit", err)
			}
			var first []byte
			if err := fixtureOwner.QueryRow(`SELECT permit FROM managed_support_route_diagnostic_permits WHERE command_id=$1`, f.command.CommandID).Scan(&first); err != nil || !armed.Load() {
				t.Fatal("missing actual durable issue", err)
			}
			got, err := f.store.Issue(t.Context(), f.command.CommandID, supportdiagnosticstore.Signer{}, f.now.Add(time.Second))
			if mode == "lost-reply" && (err != nil || got.Permit != string(first)) {
				t.Fatal("lost reply reissued or required signer", err)
			}
			if mode == "regrant" && err == nil {
				t.Fatal("new incarnation adopted old command")
			}
			if f.snapshot(t).Permits != 1 {
				t.Fatal("first permit replaced")
			}
		})
	}
}

func TestRouteDiagnosticStorageExpiryRetentionAndStalePendingRelease(t *testing.T) {
	for _, mode := range []string{"pending-expired", "permit-expired", "obsolete-grant"} {
		t.Run(mode, func(t *testing.T) {
			f := newRouteStorageFixture(t)
			if mode == "permit-expired" {
				f.callerUntil.Store(f.now.Add(120 * time.Second).UnixMilli())
			}
			f.create(t)
			at := time.UnixMilli(f.command.ExpiresAtMs + 1000)
			if mode == "permit-expired" {
				f.approve(t)
				f.issue(t)
				var expiry int64
				if err := fixtureOwner.QueryRow(`SELECT expires_at_ms FROM managed_support_route_diagnostic_permits WHERE command_id=$1`, f.command.CommandID).Scan(&expiry); err != nil {
					t.Fatal(err)
				}
				at = time.UnixMilli(expiry + 1000)
				f.callerUntil.Store(f.base.now.Add(time.Hour).UnixMilli())
			}
			if mode == "obsolete-grant" {
				if _, err := fixtureOwner.Exec(`DELETE FROM catalog_acl WHERE action='support.route-diagnostic.request'`); err != nil {
					t.Fatal(err)
				}
				if _, err := fixtureOwner.Exec(`INSERT INTO catalog_acl(actor,action,target_kind,target_id,expires) VALUES($1,'support.route-diagnostic.request','device',$2,$3)`, f.base.actor, f.command.TargetDevice, f.base.now.Add(time.Hour).Unix()); err != nil {
					t.Fatal(err)
				}
				at = f.now
			}
			other := f.command
			other.CommandID, _ = supportdiagnosticstore.CommandID(f.base.actor, "route-request-0002")
			other.RequestedAtMs = at.UnixMilli()
			other.ExpiresAtMs = at.Add(300 * time.Second).UnixMilli()
			if _, err := f.store.Create(t.Context(), f.base.actor, "route-request-0002", routeStoreWire(f.request), other, at); err != nil {
				t.Fatal("permanently unusable pending slot not released", err)
			}
		})
	}
	f := newRouteStorageFixture(t)
	f.create(t)
	f.approve(t)
	f.issue(t)
	f.deliver(t)
	raw := routeStoreWire(f.result)
	if _, err := f.accept(t.Context(), raw, f.now); err != nil {
		t.Fatal(err)
	}
	var expiry, retention int64
	if err := fixtureOwner.QueryRow(`SELECT c.expires_at_ms,c.retention_until_ms FROM managed_support_route_diagnostic_commands c WHERE id=$1`, f.command.CommandID).Scan(&expiry, &retention); err != nil {
		t.Fatal(err)
	}
	if retention-expiry != int64(time.Hour/time.Millisecond) {
		t.Fatal("immutable explicit retention not preserved")
	}
	if _, err := f.accept(t.Context(), raw, time.UnixMilli(expiry)); err == nil {
		t.Fatal("historical result replay escaped strict original expiry")
	}
	other := f.command
	other.CommandID, _ = supportdiagnosticstore.CommandID(f.base.actor, "route-request-0002")
	other.RequestedAtMs = expiry + 1000
	other.ExpiresAtMs = other.RequestedAtMs + 300000
	if _, err := f.store.Create(t.Context(), f.base.actor, "route-request-0002", routeStoreWire(f.request), other, time.UnixMilli(other.RequestedAtMs)); err != nil {
		t.Fatal("completed/expired state held pending slot", err)
	}
	if _, err := supportdiagnosticstore.New(fixtureOwner, f.guard, f.base.epoch, f.opener, f.base.issuer.ConfigRoots, f.base.issuer.PolicyRoots, 0); err == nil {
		t.Fatal("implicit unbounded retention accepted")
	}
}
