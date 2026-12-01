//go:build postgres

package deviceprovisioning

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"database/sql"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/supportdiagnostic/contract"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusauthority"
)

type routeActivationSQLFixture struct {
	*routePolicyFixture
	store    *enrollment.Store
	verifier *enrollment.StoredRouteDiagnosticActivationVerifier
	evidence RouteDiagnosticActivationEvidence
	head     supportstatusauthority.EpochHead
	clock    enrollment.RouteDiagnosticActivationClock
	current  func() time.Time
}

func newRouteActivationSQLFixture(t *testing.T) *routeActivationSQLFixture {
	t.Helper()
	p := newRoutePolicyFixture(t, false)
	if _, err := fixtureOwner.Exec(enrollment.RouteDiagnosticActivationReadSchema); err != nil {
		t.Fatal("explicit read-only owner definition", err)
	}
	f := &routeActivationSQLFixture{routePolicyFixture: p}
	f.head = f.owner.base.epoch
	started := time.Now()
	f.current = func() time.Time { return f.at.Add(time.Since(started)) }
	f.clock = func(ctx context.Context) (time.Time, error) {
		if ctx.Err() != nil {
			return time.Time{}, ctx.Err()
		}
		return f.current(), nil
	}
	var err error
	f.store, err = enrollment.NewStore(fixtureDevice, bytes.Repeat([]byte{83}, 32))
	if err != nil {
		t.Fatal(err)
	}
	f.verifier, err = enrollment.NewStoredRouteDiagnosticActivationVerifier(t.Context(), f.store, func(ctx context.Context) (int64, error) { return f.head(ctx) },
		func(ctx context.Context) (time.Time, error) { return f.clock(ctx) }, f.owner.base.issuer.PolicyRoots)
	if err != nil {
		t.Fatal("restricted reader preflight", err)
	}
	c := f.command
	f.evidence = RouteDiagnosticActivationEvidence{Command: c, Authority: supportstatus.ReconnectBinding{TargetDevice: c.TargetDevice, KeyThumbprint: c.KeyThumbprint,
		AuthorizationBinding: c.AuthorizationBinding, SecurityEpoch: c.SecurityEpoch, RevocationFloor: c.RevocationFloor, UntilMs: f.originalUntil}}
	if err = fixtureOwner.QueryRow(`SELECT a.envelope_hash,a.activation_generation,a.received_at_ms,d.offline_until*1000,c.check_count
  FROM identity_devices d JOIN identity_policy_activation a ON a.device=d.id JOIN managed_support_route_diagnostic_commands c ON c.device=d.id
  WHERE c.id=$1`, c.CommandID).Scan(&f.evidence.EnvelopeHash, &f.evidence.Generation, &f.evidence.ActivatedAtMs, &f.evidence.OfflineUntilMs, &f.evidence.CheckCount); err != nil {
		t.Fatal(err)
	}
	return f
}
func (f *routeActivationSQLFixture) verify(t *testing.T) (contract.LiveBinding, error) {
	t.Helper()
	return f.verifier.VerifyRouteDiagnosticActivation(t.Context(), f.evidence, f.current())
}
func (f *routeActivationSQLFixture) unchanged(t *testing.T, proofs, approvals, permits int) {
	t.Helper()
	var p, a, r int
	if err := fixtureOwner.QueryRow(`SELECT(SELECT count(*) FROM managed_support_route_diagnostic_proofs),
  (SELECT count(*) FROM managed_support_route_diagnostic_approvals),(SELECT count(*) FROM managed_support_route_diagnostic_permits)`).Scan(&p, &a, &r); err != nil || p != proofs || a != approvals || r != permits {
		t.Fatal("read changed producer custody", err)
	}
}

func TestRouteActivationSQLJoinsRestrictedWorkersAcrossPinnedChannel(t *testing.T) {
	f := newRouteActivationSQLFixture(t)
	if live, err := f.verify(t); err != nil || live.RouteRef != f.command.RouteRef || live.CheckCount != 1 {
		t.Fatal("actual restricted activation", err)
	}
	f.unchanged(t, 1, 0, 0)
	pki := newRouteActivationPKI(t)
	publisherPin := sha256.Sum256(pki.unrelated.Leaf.RawSubjectPublicKeyInfo)
	_, origin := startRouteActivationServer(t, pki, f.verifier, f.clock, publisherPin)
	configClient, err := NewRouteDiagnosticActivationClient(origin, pki.roots, pki.client, pki.serverPin)
	if err != nil {
		t.Fatal(err)
	}
	policyClient, err := NewRouteDiagnosticActivationClient(origin, pki.roots, pki.unrelated, pki.serverPin)
	if err != nil {
		t.Fatal(err)
	}
	f.approver.activation = configClient
	f.issuer.activation = policyClient
	input := f.candidate(t)
	defer input.clear()
	approval, err := f.approve(t, input)
	if err != nil {
		t.Fatal("CONFIG through restricted reader", err)
	}
	f.state(t, 0, 1, 1)
	f.at = time.UnixMilli(approval.ApprovedAtMs).Add(time.Second)
	offer, created, err := f.issue(t)
	if err != nil || !created || offer.Command != f.command || !bytes.Equal([]byte(offer.Permit), f.policyBytes(t)) {
		t.Fatal("POLICY through restricted reader", err)
	}
	f.unchanged(t, 0, 1, 1)
	f.policyState(t, 1, 1)
}

func TestRouteActivationSQLRejectsChangedHolderGrantAndActivation(t *testing.T) {
	for _, mode := range []string{"holder", "revision", "grant", "account", "device", "floor", "database-epoch", "activation", "digest", "offline"} {
		t.Run(mode, func(t *testing.T) {
			f := newRouteActivationSQLFixture(t)
			var err error
			switch mode {
			case "holder":
				f.evidence.Command.TargetDevice = "foreign-route-device-0001"
				f.evidence.Authority.TargetDevice = f.evidence.Command.TargetDevice
			case "revision":
				f.evidence.Command.RouteRef.PolicyRevision++
			case "grant":
				_, err = fixtureOwner.Exec(`UPDATE identity_accounts SET grant_hash=$2 WHERE owner=$1`, f.owner.base.owner, identity.Hash([]byte("synthetic replacement grant")))
			case "account":
				_, err = fixtureOwner.Exec(`UPDATE identity_accounts SET enabled=false WHERE owner=$1`, f.owner.base.owner)
			case "device":
				_, err = fixtureOwner.Exec(`UPDATE identity_devices SET approved=false WHERE id=$1`, f.command.TargetDevice)
			case "floor":
				_, err = fixtureOwner.Exec(`UPDATE managed_support_status_device_floors SET floor=floor+1 WHERE device=$1`, f.command.TargetDevice)
			case "database-epoch":
				_, err = fixtureOwner.Exec(`UPDATE managed_support_status_epoch SET security_epoch=security_epoch+1 WHERE singleton`)
			case "activation":
				_, err = fixtureOwner.Exec(`UPDATE identity_policy_activation SET policy_revision=policy_revision+1,outcome='rolled_back',active_policy_revision=0,received_at_ms=received_at_ms+1 WHERE device=$1`, f.command.TargetDevice)
			case "digest":
				f.evidence.EnvelopeHash = identity.Hash([]byte("synthetic other envelope"))
			case "offline":
				_, err = fixtureOwner.Exec(`UPDATE identity_devices SET offline_until=$2 WHERE id=$1`, f.command.TargetDevice, f.current().Unix())
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, err = f.verify(t); err == nil {
				t.Fatal("changed authority verified")
			}
			f.unchanged(t, 1, 0, 0)
		})
	}
}

func TestRouteActivationSQLUsesOwnedClockWithoutAuthorityLocks(t *testing.T) {
	f := newRouteActivationSQLFixture(t)
	tx, err := fixtureOwner.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	// Real incompatible writer locks remain held during the read. Fresh MVCC
	// sees the committed snapshot; caller-side CONFIG/POLICY fences still own
	// the decision. In particular, no shared Store.Now UPDATE can deadlock here.
	for _, q := range []string{`SELECT owner FROM identity_accounts FOR UPDATE`, `SELECT id FROM identity_devices FOR UPDATE`,
		`SELECT device FROM identity_policy_activation FOR UPDATE`, `SELECT singleton FROM managed_support_status_epoch FOR UPDATE`, `SELECT id FROM identity_clock FOR UPDATE`} {
		if _, err = tx.ExecContext(t.Context(), q); err != nil {
			t.Fatal(err)
		}
	}
	if _, err = tx.ExecContext(t.Context(), `UPDATE identity_clock SET second=$1 WHERE id`, f.current().Unix()+10); err != nil {
		t.Fatal(err)
	}
	if _, err = f.verify(t); err != nil {
		t.Fatal("reader acquired incompatible authority/clock lock", err)
	}
	if err = tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	var before, after int64
	if err = fixtureOwner.QueryRow(`SELECT second FROM identity_clock WHERE id`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	if _, err = f.verify(t); err != nil {
		t.Fatal(err)
	}
	if err = fixtureOwner.QueryRow(`SELECT second FROM identity_clock WHERE id`).Scan(&after); err != nil || after != before {
		t.Fatal("reader mutated shared clock", err)
	}
	if _, err = fixtureOwner.Exec(`UPDATE identity_clock SET second=$1 WHERE id`, f.current().Unix()+10); err != nil {
		t.Fatal(err)
	}
	if _, err = f.verify(t); err == nil {
		t.Fatal("reader adopted a future durable floor")
	}
	f.unchanged(t, 1, 0, 0)
}

func TestRouteActivationSQLBoundsCiphertextAndRejectsForeignCrypto(t *testing.T) {
	for _, mode := range []string{"empty", "oversize", "ciphertext", "enrollment-key", "policy-root"} {
		t.Run(mode, func(t *testing.T) {
			f := newRouteActivationSQLFixture(t)
			var err error
			switch mode {
			case "empty":
				_, err = fixtureOwner.Exec(`UPDATE identity_devices SET publication=''::bytea WHERE id=$1`, f.command.TargetDevice)
			case "oversize":
				_, err = fixtureOwner.Exec(`UPDATE identity_devices SET publication=$2 WHERE id=$1`, f.command.TargetDevice, bytes.Repeat([]byte{1}, enrollment.MaxRouteDiagnosticPublicationCiphertext+1))
			case "ciphertext":
				_, err = fixtureOwner.Exec(`UPDATE identity_devices SET publication=$2 WHERE id=$1`, f.command.TargetDevice, bytes.Repeat([]byte{1}, 48))
			case "enrollment-key":
				var foreign *enrollment.Store
				foreign, err = enrollment.NewStore(fixtureDevice, bytes.Repeat([]byte{92}, 32))
				if err == nil {
					f.verifier, err = enrollment.NewStoredRouteDiagnosticActivationVerifier(t.Context(), foreign, f.head, f.clock, f.owner.base.issuer.PolicyRoots)
				}
			case "policy-root":
				f.verifier, err = enrollment.NewStoredRouteDiagnosticActivationVerifier(t.Context(), f.store, f.head, f.clock, map[string]*ecdsa.PublicKey{f.owner.base.issuer.PolicyKeyID: &f.key.PublicKey})
			}
			if err != nil {
				t.Fatal("synthetic mutation", err)
			}
			if _, err = f.verify(t); err == nil {
				t.Fatal("invalid publication verified")
			}
			f.unchanged(t, 1, 0, 0)
		})
	}
}

func TestRouteActivationSQLRechecksEpochAndCancellation(t *testing.T) {
	for _, mode := range []string{"unavailable-head", "post-read-head", "post-crypto-head", "expired", "future-caller", "backward-clock", "cancel", "statement-timeout"} {
		t.Run(mode, func(t *testing.T) {
			f := newRouteActivationSQLFixture(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var calls atomic.Int32
			switch mode {
			case "unavailable-head":
				f.head = func(context.Context) (int64, error) { return 0, errors.New("synthetic unavailable head") }
			case "post-read-head", "post-crypto-head":
				f.head = func(context.Context) (int64, error) {
					n := calls.Add(1)
					limit := int32(3)
					if mode == "post-crypto-head" {
						limit = 4
					}
					if n >= limit {
						return f.owner.base.head.Load() + 1, nil
					}
					return f.owner.base.head.Load(), nil
				}
			case "expired":
				f.at = time.UnixMilli(f.originalUntil)
			case "backward-clock":
				var ticks atomic.Int32
				f.clock = func(context.Context) (time.Time, error) {
					if ticks.Add(1) > 1 {
						return f.at.Add(-time.Second), nil
					}
					return f.current(), nil
				}
			case "cancel":
				cancel()
			case "statement-timeout":
				lock, err := fixtureOwner.BeginTx(t.Context(), nil)
				if err != nil {
					t.Fatal(err)
				}
				defer lock.Rollback()
				if _, err = lock.Exec(`LOCK TABLE identity_devices IN ACCESS EXCLUSIVE MODE`); err != nil {
					t.Fatal(err)
				}
			}
			at := f.current()
			if mode == "future-caller" {
				at = at.Add(time.Second)
			}
			if _, err := f.verifier.VerifyRouteDiagnosticActivation(ctx, f.evidence, at); err == nil {
				t.Fatal("late/unavailable read verified")
			}
			f.unchanged(t, 1, 0, 0)
		})
	}
}

func TestRouteActivationSQLRestrictsRolesAndOwnerUpgrade(t *testing.T) {
	f := newRouteActivationSQLFixture(t)
	for _, db := range []*sql.DB{fixtureOwner, fixtureControl, fixtureSigner, fixtureSourceWorker} {
		store, err := enrollment.NewStore(db, bytes.Repeat([]byte{83}, 32))
		if err != nil {
			t.Fatal(err)
		}
		if _, err = enrollment.NewStoredRouteDiagnosticActivationVerifier(t.Context(), store, f.head, f.clock, f.owner.base.issuer.PolicyRoots); !errors.Is(err, enrollment.ErrDenied) {
			t.Fatal("foreign reader role", err)
		}
		if _, err = db.Exec(`SELECT * FROM managed_support_route_activation_read($1,$2,$3,$4,$5)`, f.command.TargetDevice, f.command.KeyThumbprint, f.command.RouteRef.PolicyRevision, f.owner.base.head.Load(), f.current().UnixMilli()); err == nil {
			t.Fatal("foreign raw reader")
		}
	}
	for _, query := range []string{`SELECT security_epoch FROM managed_support_status_epoch`, `SELECT floor FROM managed_support_status_device_floors`,
		`SELECT floor FROM managed_support_status_account_floors`, `SELECT command FROM managed_support_route_diagnostic_commands`} {
		if _, err := fixtureDevice.Exec(query); err == nil {
			t.Fatal("raw authority grant added")
		}
	}
	for _, late := range []bool{false, true} {
		tx, err := fixtureOwner.BeginTx(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, definition := range SupportRouteDiagnosticOwnerDefinitions() {
			if _, err = tx.ExecContext(t.Context(), definition); err != nil {
				tx.Rollback()
				t.Fatal(err)
			}
		}
		if late {
			if _, err = tx.Exec(`SELECT route_activation_missing_fixture_tail()`); err == nil {
				tx.Rollback()
				t.Fatal("missing late failure")
			}
			if err = tx.Rollback(); err != nil {
				t.Fatal(err)
			}
		} else if err = tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.verify(t); err != nil {
		t.Fatal("owner replay changed reader", err)
	}
	var n int
	if err := fixtureOwner.QueryRow(`SELECT count(*) FROM pg_proc p JOIN pg_namespace ns ON ns.oid=p.pronamespace WHERE ns.nspname='public'
  AND p.proname LIKE 'managed_support_route_activation_%' AND has_function_privilege('syn443_identity_api',p.oid,'EXECUTE')`).Scan(&n); err != nil || n != 1 {
		t.Fatal("reader function scope", n, err)
	}
	f.unchanged(t, 1, 0, 0)
	for _, mode := range []string{"missing-execute", "raw-floor", "overload", "empty-roots", "future-clock", "missing-head"} {
		t.Run(mode, func(t *testing.T) {
			roots, clock, head := f.owner.base.issuer.PolicyRoots, f.clock, f.head
			switch mode {
			case "missing-execute":
				if _, err := fixtureOwner.Exec(`REVOKE EXECUTE ON FUNCTION public.managed_support_route_activation_read(text,text,bigint,bigint,bigint) FROM syn443_identity_api`); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					if _, err := fixtureOwner.Exec(enrollment.RouteDiagnosticActivationReadSchema); err != nil {
						t.Error(err)
					}
				})
			case "raw-floor":
				if _, err := fixtureOwner.Exec(`GRANT SELECT(floor) ON managed_support_status_device_floors TO syn443_identity_api`); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					if _, err := fixtureOwner.Exec(`REVOKE SELECT(floor) ON managed_support_status_device_floors FROM syn443_identity_api`); err != nil {
						t.Error(err)
					}
				})
			case "overload":
				if _, err := fixtureOwner.Exec(`CREATE FUNCTION public.managed_support_route_activation_read(text) RETURNS integer LANGUAGE sql AS 'SELECT 1'; GRANT EXECUTE ON FUNCTION public.managed_support_route_activation_read(text) TO syn443_identity_api`); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					if _, err := fixtureOwner.Exec(`DROP FUNCTION public.managed_support_route_activation_read(text)`); err != nil {
						t.Error(err)
					}
				})
			case "empty-roots":
				roots = nil
			case "future-clock":
				clock = func(context.Context) (time.Time, error) { return time.UnixMilli(contract.MaxInteger), nil }
			case "missing-head":
				head = nil
			}
			if _, err := enrollment.NewStoredRouteDiagnosticActivationVerifier(t.Context(), f.store, head, clock, roots); !errors.Is(err, enrollment.ErrDenied) {
				t.Fatal("unsafe constructor dependency accepted", err)
			}
		})
	}
}
