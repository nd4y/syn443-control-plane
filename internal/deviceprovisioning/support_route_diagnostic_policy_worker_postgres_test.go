//go:build postgres

package deviceprovisioning

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"database/sql"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/nd4y/syn443-control-plane/internal/supportdiagnostic/contract"
	"github.com/nd4y/syn443-control-plane/internal/supportdiagnosticstore"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
)

type routePolicyFixture struct {
	*routeConfigFixture
	issuer                     *RouteDiagnosticPolicyIssuer
	command                    contract.Command
	incarnation, originalUntil int64
}

func newRoutePolicyFixture(t *testing.T, ready bool) *routePolicyFixture {
	t.Helper()
	config := newRouteConfigFixture(t)
	if _, err := fixtureOwner.Exec(routeDiagnosticPolicySchema); err != nil {
		t.Fatal("explicit POLICY owner definition", err)
	}
	original := config.candidate(t)
	defer original.clear()
	f := &routePolicyFixture{routeConfigFixture: config, command: original.command, incarnation: original.incarnation, originalUntil: original.until}
	if ready {
		view, err := config.approve(t, original)
		if err != nil {
			t.Fatal(err)
		}
		f.at = time.UnixMilli(view.ApprovedAtMs).Add(time.Second)
	}
	var err error
	f.issuer, err = NewRouteDiagnosticPolicyIssuer(t.Context(), fixtureSigner, f.owner.base.epoch, routeActivationFunc(f.verifyActivation),
		f.owner.base.issuer.PolicyKeyID, f.owner.base.issuer.PolicyKey, f.owner.base.issuer.ConfigRoots, f.owner.base.issuer.PolicyRoots)
	if err != nil {
		t.Fatal(err)
	}
	return f
}
func (f *routePolicyFixture) issue(t *testing.T) (contract.DeviceOffer, bool, error) {
	t.Helper()
	return f.issuer.issue(t.Context(), f.command.CommandID, f.at)
}
func (f *routePolicyFixture) policyState(t *testing.T, permits, audits int) {
	t.Helper()
	var p, a int
	if err := fixtureOwner.QueryRow(`SELECT(SELECT count(*) FROM managed_support_route_diagnostic_permits),(SELECT count(*) FROM catalog_audit WHERE action='support.route-diagnostic.issue')`).Scan(&p, &a); err != nil || p != permits || a != audits {
		t.Fatal("first POLICY custody", p, a, err)
	}
}
func (f *routePolicyFixture) policyBytes(t *testing.T) []byte {
	t.Helper()
	var raw []byte
	if err := fixtureOwner.QueryRow(`SELECT permit FROM managed_support_route_diagnostic_permits WHERE command_id=$1`, f.command.CommandID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	return raw
}
func (f *routePolicyFixture) advancePolicy(t *testing.T) {
	t.Helper()
	var issued int64
	if err := fixtureOwner.QueryRow(`SELECT issued_at_ms FROM managed_support_route_diagnostic_permits WHERE command_id=$1`, f.command.CommandID).Scan(&issued); err != nil {
		t.Fatal(err)
	}
	f.at = time.UnixMilli(issued).Add(time.Second)
}

func TestRouteDiagnosticPolicyJoinsRestrictedCONFIGWithoutReceiptAccess(t *testing.T) {
	f := newRoutePolicyFixture(t, true)
	firstConfig := f.compact(t)
	defer clear(firstConfig)
	made, err := f.issuer.RunOnce(t.Context(), f.at)
	if err != nil || !made {
		t.Fatal("first restricted POLICY", err)
	}
	f.advancePolicy(t)
	f.issuer.key = nil
	offer, created, err := f.issue(t)
	if err != nil || created || offer.Command != f.command || !bytes.Equal([]byte(offer.Permit), f.policyBytes(t)) {
		t.Fatal("exact no-signer retry", err)
	}
	tx, err := fixtureSigner.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	r, err := f.issuer.fence(t.Context(), tx, f.command.CommandID, f.owner.base.head.Load(), f.at)
	defer r.clear()
	if err != nil {
		t.Fatal(err)
	}
	live, err := f.issuer.active(t.Context(), r, func() time.Time { return f.at })
	if err != nil {
		t.Fatal(err)
	}
	if _, err = policy.VerifySupportRouteDiagnosticPermit(offer.Permit, string(firstConfig), f.command, live,
		contract.OperatorBinding{RequesterHash: r.actor, GrantIncarnation: r.incarnation, UntilMs: r.until}, f.issuer.configRoots, f.issuer.policyRoots, f.at); err != nil {
		t.Fatal(err)
	}
	if err = tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if made, err = f.issuer.RunOnce(t.Context(), f.at); err != nil || made {
		t.Fatal("issued row selected again", err)
	}
	if !bytes.Equal(firstConfig, f.compact(t)) {
		t.Fatal("POLICY replaced first CONFIG")
	}
	f.state(t, 0, 1, 1)
	f.policyState(t, 1, 1)
}

func TestRouteDiagnosticPolicySerializesFirstAndConflictingRetry(t *testing.T) {
	f := newRoutePolicyFixture(t, true)
	var wg sync.WaitGroup
	offers := make([]contract.DeviceOffer, 2)
	created := make([]bool, 2)
	errs := make([]error, 2)
	for i := range 2 {
		wg.Go(func() { offers[i], created[i], errs[i] = f.issue(t) })
	}
	wg.Wait()
	if errs[0] != nil || errs[1] != nil || offers[0] != offers[1] || created[0] == created[1] {
		t.Fatal("concurrent first POLICY", errs)
	}
	f.advancePolicy(t)
	first := f.policyBytes(t)
	defer clear(first)
	tx, err := fixtureSigner.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	r, err := f.issuer.fence(t.Context(), tx, f.command.CommandID, f.owner.base.head.Load(), f.at)
	defer r.clear()
	if err != nil {
		t.Fatal(err)
	}
	changed := append([]byte(nil), r.permit...)
	changed[len(changed)-1] ^= 1
	defer clear(changed)
	_, err = tx.Exec(`SELECT managed_support_route_policy_record($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`, f.command.CommandID, f.owner.base.head.Load(), f.at.UnixMilli(),
		r.requestHash, r.approvalHash, r.envelopeHash, r.generation, r.until, changed, r.issued, r.permitUntil)
	var state interface{ SQLState() string }
	if !errors.As(err, &state) || state.SQLState() != "23505" {
		t.Fatal("different first bytes were adopted", err)
	}
	if err = tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, f.policyBytes(t)) {
		t.Fatal("conflict replaced first permit")
	}
	f.policyState(t, 1, 1)
}

func TestRouteDiagnosticPolicyRejectsForeignProofPurposeAndRoots(t *testing.T) {
	for _, mode := range []string{"pending", "purpose", "CONFIG-roots", "POLICY-roots", "CONFIG-key"} {
		t.Run(mode, func(t *testing.T) {
			f := newRoutePolicyFixture(t, mode != "pending" && mode != "purpose")
			switch mode {
			case "purpose":
				c := f.command
				foreign, err := policy.IssueSupportReconnectApproval(supportstatus.ReconnectCommand{SchemaVersion: 1, Action: supportstatus.ReconnectAction,
					CommandID: c.CommandID, TargetDevice: c.TargetDevice, KeyThumbprint: c.KeyThumbprint, AuthorizationBinding: c.AuthorizationBinding,
					SecurityEpoch: c.SecurityEpoch, RevocationFloor: c.RevocationFloor, RequestedAtMs: c.RequestedAtMs, ExpiresAtMs: c.ExpiresAtMs},
					supportstatus.ReconnectOperatorBinding{RequesterHash: f.owner.base.actor, GrantIncarnation: f.incarnation, UntilMs: f.originalUntil}, "config-test", f.owner.base.configKey, f.at)
				if err != nil {
					t.Fatal(err)
				}
				requestHash, err := contract.CommandHash(c)
				if err != nil {
					t.Fatal(err)
				}
				// Deliberately invalid owner-only seed. No trigger bypass and no success
				// claim: a valid signature of another purpose must still be rejected.
				tx, err := fixtureOwner.BeginTx(t.Context(), nil)
				if err != nil {
					t.Fatal(err)
				}
				defer tx.Rollback()
				if _, err = tx.Exec(`INSERT INTO managed_support_route_diagnostic_approvals(command_id,approval,approval_hash,approved_at_ms,expires_at_ms) VALUES($1,$2,$3,$4,$5)`, c.CommandID, []byte(foreign), identity.Hash([]byte(foreign)), f.at.UnixMilli(), f.originalUntil); err != nil {
					t.Fatal(err)
				}
				if _, err = tx.Exec(`DELETE FROM managed_support_route_diagnostic_proofs WHERE command_id=$1`, c.CommandID); err != nil {
					t.Fatal(err)
				}
				if _, err = tx.Exec(`INSERT INTO catalog_audit(actor,action,target,request_id,observed_at,before_hash,after_hash,outcome) VALUES($1,'support.route-diagnostic.approve',$2,$3,$4,$5,$6,'allowed')`, f.owner.base.actor, c.TargetDevice, f.operation(), f.at.Unix(), requestHash, identity.Hash([]byte(foreign))); err != nil {
					t.Fatal(err)
				}
				if err = tx.Commit(); err != nil {
					t.Fatal(err)
				}
				f.at = f.at.Add(time.Second)
			case "CONFIG-roots":
				f.issuer.configRoots = f.owner.base.issuer.PolicyRoots
			case "POLICY-roots":
				f.issuer.policyRoots = f.owner.base.issuer.ConfigRoots
			case "CONFIG-key":
				f.issuer.key = f.owner.base.configKey
				f.issuer.kid = "config-test"
			}
			if _, _, err := f.issue(t); err == nil {
				t.Fatal("foreign/unready approval issued")
			}
			f.policyState(t, 0, 0)
			if mode == "pending" {
				if made, err := f.issuer.RunOnce(t.Context(), f.at); err != nil || made {
					t.Fatal("unconsumed proof selected", err)
				}
				f.state(t, 1, 0, 0)
			} else {
				f.state(t, 0, 1, 1)
			}
		})
	}
}

func TestRouteDiagnosticPolicyRejectsWithdrawnCurrentAuthority(t *testing.T) {
	for _, mode := range []string{"grant", "floor", "device", "epoch", "activation", "account"} {
		t.Run(mode, func(t *testing.T) {
			f := newRoutePolicyFixture(t, true)
			var err error
			switch mode {
			case "grant":
				_, err = fixtureOwner.Exec(`UPDATE catalog_acl SET expires=expires+1 WHERE action='support.route-diagnostic.request'`)
			case "floor":
				_, err = fixtureOwner.Exec(`UPDATE managed_support_status_device_floors SET floor=floor+1 WHERE device=$1`, f.command.TargetDevice)
			case "device":
				_, err = fixtureOwner.Exec(`UPDATE identity_devices SET active=false WHERE id=$1`, f.command.TargetDevice)
			case "epoch":
				f.owner.base.head.Add(1)
			case "activation":
				_, err = fixtureOwner.Exec(`UPDATE identity_policy_activation SET policy_revision=policy_revision+1,outcome='rolled_back',active_policy_revision=0,received_at_ms=received_at_ms+1 WHERE device=$1`, f.command.TargetDevice)
			case "account":
				_, err = fixtureOwner.Exec(`UPDATE identity_accounts SET enabled=false WHERE owner=$1`, f.owner.base.owner)
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err = f.issue(t); err == nil {
				t.Fatal("withdrawn original authority issued")
			}
			f.policyState(t, 0, 0)
		})
	}
}

func TestRouteDiagnosticPolicyRequiresBoundedIndependentActivation(t *testing.T) {
	for _, mode := range []string{"unavailable", "holder", "route", "count", "deadline", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			f := newRoutePolicyFixture(t, true)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			f.issuer.activation = routeActivationFunc(func(check context.Context, e RouteDiagnosticActivationEvidence, at time.Time) (contract.LiveBinding, error) {
				deadline, bounded := check.Deadline()
				if !bounded || time.Until(deadline) > 2*time.Second {
					t.Fatal("unbounded POLICY verifier")
				}
				live, err := f.verifyActivation(check, e, at)
				if err != nil {
					return live, err
				}
				switch mode {
				case "unavailable":
					return live, errors.New("synthetic unavailable verifier")
				case "holder":
					live.KeyThumbprint = identity.Hash([]byte("foreign policy holder"))
				case "route":
					live.RouteRef.ProfileRevision++
				case "count":
					live.CheckCount++
				case "deadline":
					live.UntilMs++
				case "cancel":
					cancel()
				}
				return live, nil
			})
			if _, _, err := f.issuer.issue(ctx, f.command.CommandID, f.at); err == nil {
				t.Fatal("invalid/late verifier issued")
			}
			f.policyState(t, 0, 0)
		})
	}
}

func TestRouteDiagnosticPolicyClockCoversDispatchAndExclusiveExpiry(t *testing.T) {
	t.Run("dispatch", func(t *testing.T) {
		f := newRoutePolicyFixture(t, true)
		if _, _, err := f.issue(t); err != nil {
			t.Fatal(err)
		}
		var issued int64
		if err := fixtureOwner.QueryRow(`SELECT issued_at_ms FROM managed_support_route_diagnostic_permits`).Scan(&issued); err != nil {
			t.Fatal(err)
		}
		tx, err := fixtureSigner.BeginTx(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		anchor := time.UnixMilli(issued - 150)
		if _, err = tx.Exec(`SELECT pg_sleep(0.35)`); err != nil {
			t.Fatal(err)
		}
		r, err := f.issuer.fence(t.Context(), tx, f.command.CommandID, f.owner.base.head.Load(), anchor)
		defer r.clear()
		if err != nil || r.issued != issued || !bytes.Equal(r.permit, f.policyBytes(t)) {
			t.Fatal("pre-SQL delay lost first permit", err)
		}
	})
	for _, mode := range []string{"before-first", "exact-retry"} {
		t.Run(mode, func(t *testing.T) {
			f := newRoutePolicyFixture(t, true)
			count := 0
			if mode == "exact-retry" {
				if _, _, err := f.issue(t); err != nil {
					t.Fatal(err)
				}
				count = 1
			}
			var until int64
			query := `SELECT expires_at_ms FROM managed_support_route_diagnostic_approvals WHERE command_id=$1`
			if mode == "exact-retry" {
				query = `SELECT expires_at_ms FROM managed_support_route_diagnostic_permits WHERE command_id=$1`
			}
			if err := fixtureOwner.QueryRow(query, f.command.CommandID).Scan(&until); err != nil {
				t.Fatal(err)
			}
			f.at = time.UnixMilli(until)
			if _, _, err := f.issue(t); err == nil {
				t.Fatal("expiry equality accepted")
			}
			f.policyState(t, count, count)
			if made, err := f.issuer.RunOnce(t.Context(), f.at); err != nil || made {
				t.Fatal("expired candidate selected", err)
			}
		})
	}
}

func TestRouteDiagnosticPolicyAuditAndCommitFencesAreAtomic(t *testing.T) {
	for _, mode := range []string{"audit-drop", "audit-rewrite", "deferred", "postcommit-epoch"} {
		t.Run(mode, func(t *testing.T) {
			f := newRoutePolicyFixture(t, true)
			if mode == "postcommit-epoch" {
				f.issuer.head = func(ctx context.Context) (int64, error) {
					var n int
					if err := fixtureOwner.QueryRowContext(ctx, `SELECT count(*) FROM managed_support_route_diagnostic_permits`).Scan(&n); err != nil {
						return 0, err
					}
					if n > 0 {
						return f.owner.base.head.Load() + 1, nil
					}
					return f.owner.base.head.Load(), nil
				}
				if _, _, err := f.issue(t); !errors.Is(err, enrollment.ErrUnavailable) {
					t.Fatal("late durable success", err)
				}
				f.policyState(t, 1, 1)
				first := f.policyBytes(t)
				defer clear(first)
				f.issuer.head = f.owner.base.epoch
				f.issuer.key = nil
				f.advancePolicy(t)
				if offer, made, err := f.issue(t); err != nil || made || !bytes.Equal([]byte(offer.Permit), first) {
					t.Fatal("durable retry reissued", err)
				}
				f.policyState(t, 1, 1)
				return
			}
			body := `IF NEW.action='support.route-diagnostic.issue' THEN RETURN NULL; END IF; RETURN NEW;`
			timing := "BEFORE INSERT"
			prefix := "CREATE TRIGGER"
			deferred := ""
			if mode == "audit-rewrite" {
				body = `IF NEW.action='support.route-diagnostic.issue' THEN NEW.after_hash:=repeat('A',43); END IF; RETURN NEW;`
			}
			if mode == "deferred" {
				body = `IF NEW.action='support.route-diagnostic.issue' THEN RAISE EXCEPTION 'synthetic POLICY commit failure'; END IF; RETURN NEW;`
				timing = "AFTER INSERT"
				prefix = "CREATE CONSTRAINT TRIGGER"
				deferred = " DEFERRABLE INITIALLY DEFERRED"
			}
			if _, err := fixtureOwner.Exec(`CREATE FUNCTION route_policy_fixture_failure() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN ` + body + ` END $$`); err != nil {
				t.Fatal(err)
			}
			if _, err := fixtureOwner.Exec(prefix + ` route_policy_fixture_failure ` + timing + ` ON catalog_audit` + deferred + ` FOR EACH ROW EXECUTE FUNCTION route_policy_fixture_failure()`); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if _, err := fixtureOwner.Exec(`DROP TRIGGER route_policy_fixture_failure ON catalog_audit; DROP FUNCTION route_policy_fixture_failure()`); err != nil {
					t.Error(err)
				}
			})
			if _, _, err := f.issue(t); err == nil {
				t.Fatal("partial POLICY committed")
			}
			f.policyState(t, 0, 0)
			f.state(t, 0, 1, 1)
		})
	}
}

func TestRouteDiagnosticPolicyRolesAndOwnerUpgradePreserveCustody(t *testing.T) {
	f := newRoutePolicyFixture(t, true)
	build := func(db *sql.DB, verifier RouteDiagnosticActivationVerifier, kid string, key *ecdsa.PrivateKey, configs, roots map[string]*ecdsa.PublicKey) error {
		_, err := NewRouteDiagnosticPolicyIssuer(t.Context(), db, f.owner.base.epoch, verifier, kid, key, configs, roots)
		return err
	}
	for _, db := range []*sql.DB{fixtureOwner, fixtureControl, fixtureDevice, fixtureSourceWorker} {
		if build(db, f.issuer.activation, f.issuer.kid, f.issuer.key, f.issuer.configRoots, f.issuer.policyRoots) == nil {
			t.Fatal("foreign role enabled issuer")
		}
	}
	if build(fixtureSigner, nil, f.issuer.kid, f.issuer.key, f.issuer.configRoots, f.issuer.policyRoots) == nil ||
		build(fixtureSigner, f.issuer.activation, f.issuer.kid, f.issuer.key, f.issuer.policyRoots, f.issuer.policyRoots) == nil {
		t.Fatal("missing verifier/overlapping roots enabled issuer")
	}
	for _, query := range []string{`SELECT receipt FROM managed_support_route_diagnostic_proofs`, `SELECT permit FROM managed_support_route_diagnostic_permits`,
		`SELECT nextval('managed_support_route_diagnostic_incarnation_sequence')`, `SELECT * FROM managed_support_route_control_scope(NULL,NULL,NULL,NULL,NULL,1,2,1,1)`} {
		if _, err := fixtureSigner.Exec(query); err == nil {
			t.Fatal("raw POLICY access")
		}
	}
	for _, db := range []*sql.DB{fixtureControl, fixtureDevice, fixtureSourceWorker} {
		if _, err := db.Exec(`SELECT managed_support_route_policy_candidate(7,1)`); err == nil {
			t.Fatal("foreign fixed entry access")
		}
	}
	first, _, err := f.issue(t)
	if err != nil {
		t.Fatal(err)
	}
	f.advancePolicy(t)
	defs := SupportRouteDiagnosticOwnerDefinitions()
	// This POLICY fixture owns the original prefix. DEVICE and the activation
	// reader append separately tested definitions; reinstall the complete list.
	prefix := []string{supportdiagnosticstore.Schema, RouteDiagnosticAdmissionSchema,
		RouteDiagnosticControlSchema, routeDiagnosticConfigSchema, routeDiagnosticPolicySchema}
	if len(defs) < len(prefix) {
		t.Fatal("missing POLICY owner definitions")
	}
	for index, definition := range prefix {
		if defs[index] != definition {
			t.Fatal("POLICY owner definition order or identity")
		}
	}
	for _, late := range []bool{true, false, false} {
		tx, err := fixtureOwner.BeginTx(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, definition := range defs {
			if _, err = tx.ExecContext(t.Context(), definition); err != nil {
				tx.Rollback()
				t.Fatal(err)
			}
		}
		if late {
			if _, err = tx.Exec(`SELECT route_policy_intentionally_absent_fixture_function()`); err == nil {
				tx.Rollback()
				t.Fatal("late failure absent")
			}
			if err = tx.Rollback(); err != nil {
				t.Fatal(err)
			}
		} else if err = tx.Commit(); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal([]byte(first.Permit), f.policyBytes(t)) {
			t.Fatal("owner upgrade changed first permit")
		}
	}
	var count int
	if err := fixtureOwner.QueryRow(`SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='public' AND p.proname LIKE 'managed_support_route_policy_%' AND has_function_privilege('syn443_identity_publisher',p.oid,'EXECUTE')`).Scan(&count); err != nil || count != 3 {
		t.Fatal("exact POLICY entries", count, err)
	}
	f.issuer.key = nil
	if next, made, err := f.issue(t); err != nil || made || next != first {
		t.Fatal("upgrade changed exact replay", err)
	}
	f.policyState(t, 1, 1)
	f.state(t, 0, 1, 1)
}

func TestRouteDiagnosticPolicyCryptographicActivationAcrossPinnedRoles(t *testing.T) {
	f := newRoutePolicyFixture(t, false)
	pki := newRouteActivationPKI(t)
	publisherPin := sha256.Sum256(pki.unrelated.Leaf.RawSubjectPublicKeyInfo)
	var clock atomic.Int64
	clock.Store(f.at.UnixMilli())
	_, origin := startRouteActivationServer(t, pki, f.activation, func(context.Context) (time.Time, error) {
		return time.UnixMilli(clock.Load()), nil
	}, publisherPin)
	configClient, err := NewRouteDiagnosticActivationClient(origin, pki.roots, pki.client, pki.serverPin)
	if err != nil {
		t.Fatal("CONFIG did not construct its isolated client")
	}
	policyClient, err := NewRouteDiagnosticActivationClient(origin, pki.roots, pki.unrelated, pki.serverPin)
	if err != nil {
		t.Fatal("POLICY did not construct its isolated client")
	}
	f.approver.activation = configClient
	f.issuer.activation = policyClient
	input := f.candidate(t)
	defer input.clear()
	approval, err := f.approve(t, input)
	if err != nil {
		t.Fatal("CONFIG could not verify and consume its original proof", err)
	}
	f.state(t, 0, 1, 1)
	f.at = time.UnixMilli(approval.ApprovedAtMs).Add(time.Second)
	clock.Store(f.at.UnixMilli())
	offer, created, err := f.issue(t)
	if err != nil || !created || offer.Command != f.command || !bytes.Equal([]byte(offer.Permit), f.policyBytes(t)) {
		t.Fatal("POLICY could not verify the restricted first proof", err)
	}
	f.policyState(t, 1, 1)
}
