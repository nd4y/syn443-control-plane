//go:build postgres

package deviceprovisioning

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/nd4y/syn443-control-plane/internal/supportdiagnostic/contract"
)

type routeActivationFunc func(context.Context, RouteDiagnosticActivationEvidence, time.Time) (contract.LiveBinding, error)

func (f routeActivationFunc) VerifyRouteDiagnosticActivation(ctx context.Context, e RouteDiagnosticActivationEvidence, at time.Time) (contract.LiveBinding, error) {
	return f(ctx, e, at)
}

type routeConfigFixture struct {
	*routeControlFixture
	approver   *RouteDiagnosticConfigApprover
	activation *enrollment.RouteDiagnosticActivationVerifier
	at         time.Time
}

func newRouteConfigFixture(t *testing.T) *routeConfigFixture {
	t.Helper()
	f := newRouteControlFixture(t)
	if _, err := fixtureOwner.Exec(routeDiagnosticConfigSchema); err != nil {
		t.Fatal("explicit CONFIG schema", err)
	}
	layer, err := enrollment.NewStore(fixtureSigner, bytes.Repeat([]byte{91}, 32))
	if err != nil {
		t.Fatal(err)
	}
	receipt := f.receipt(t, f.operation(), f.owner.request)
	scope, err := verifyRouteDiagnosticOperator(t.Context(), f.v, receipt, f.control.Origin, f.control.AssuranceACR, f.now)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(receipt)
	defer clear(raw)
	sealed := layer.Seal(raw, routeDiagnosticAdmissionAAD(scope.CommandID))
	defer clear(sealed)
	// Original authentication and active-publication verification use the real
	// existing rules, then actual restricted CONTROL SQL stages the first proof.
	// CONTROL/CONFIG use key91; only the independent enrollment owner has key83.
	tx, err := fixtureControl.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	scope.SecurityEpoch = f.owner.base.head.Load()
	scope.ObservedAtMs = f.now.UnixMilli()
	backend := f.backend.(*sqlRouteDiagnosticOperator)
	candidate, err := backend.candidate(t.Context(), tx, scope, f.now, false)
	defer candidate.clear()
	if err != nil {
		t.Fatal(err)
	}
	command, err := candidateCommand(candidate, scope, f.now)
	if err != nil {
		t.Fatal(err)
	}
	live, err := backend.active(t.Context(), candidate, scope, command, func() time.Time { return f.now })
	if err != nil {
		t.Fatal(err)
	}
	var persisted []byte
	var state string
	var until int64
	err = tx.QueryRowContext(t.Context(), `SELECT command,state,response_until_ms FROM managed_support_route_control_admit($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)`,
		scope.Actor, scope.RequestID, scope.Device, routeDiagnosticInput(scope), scope.BodyHash, scope.AcceptedAtMs, scope.PrincipalUntilMs, scope.SecurityEpoch, scope.ObservedAtMs,
		sealed, candidate.activationHash, live.CheckCount, live.UntilMs, time.Hour.Milliseconds(), scope.ObservedAtMs).Scan(&persisted, &state, &until)
	if err != nil {
		t.Fatal("actual restricted first admission", err)
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	p := &ConfigurationPublisher{Store: layer, Verifier: f.v, Origin: f.control.Origin, AssuranceACR: f.control.AssuranceACR, KeyID: "config-test", Key: f.owner.base.configKey, Roots: f.owner.base.issuer.ConfigRoots}
	out := &routeConfigFixture{routeControlFixture: f, at: f.now.Add(time.Second)}
	out.activation, err = enrollment.NewRouteDiagnosticActivationVerifier(out.readActivation, func(ctx context.Context, ref enrollment.RouteDiagnosticPublicationRef, cipher []byte) ([]byte, error) {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return f.owner.opener.Open(cipher, "publication/v1/"+ref.TargetDevice+"/"+strconv.FormatInt(ref.Revision, 10))
	}, f.owner.base.issuer.PolicyRoots)
	if err != nil {
		t.Fatal("enrollment activation verifier", err)
	}
	out.approver, err = NewRouteDiagnosticConfigApprover(t.Context(), p, f.owner.base.epoch, routeActivationFunc(out.verifyActivation))
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func (f *routeConfigFixture) verifyActivation(ctx context.Context, e RouteDiagnosticActivationEvidence, at time.Time) (contract.LiveBinding, error) {
	return f.activation.VerifyRouteDiagnosticActivation(ctx, e, at)
}

// The independently authorized enrollment fixture reader uses its existing
// owner connection and key83. CONFIG keeps key91; POLICY gets neither. Plain
// SELECT avoids waiting on the caller's authority/activation row locks. The
// actual CONFIG/POLICY final fences still reject concurrent committed changes.
func (f *routeControlFixture) readActivation(ctx context.Context, ref enrollment.RouteDiagnosticPublicationRef) (enrollment.RouteDiagnosticPublication, error) {
	var p enrollment.RouteDiagnosticPublication
	err := fixtureOwner.QueryRowContext(ctx, `SELECT d.id,d.jkt,d.revision,
 CASE WHEN octet_length(d.publication) BETWEEN 29 AND $4 THEN d.publication ELSE NULL END,
 a.grant_hash,d.publication_grant_hash,a.enabled,d.active,d.approved,a.valid_until*1000,
 e.security_epoch,GREATEST(af.floor,df.floor),r.envelope_hash,r.outcome,r.policy_revision,r.active_policy_revision,
 r.activation_generation,r.received_at_ms,d.offline_until*1000
 FROM identity_devices d JOIN identity_accounts a ON a.owner=d.owner
 JOIN identity_policy_activation r ON r.device=d.id
 JOIN managed_support_status_account_floors af ON af.owner=d.owner
 JOIN managed_support_status_device_floors df ON df.device=d.id
 JOIN managed_support_status_epoch e ON e.singleton
 WHERE d.id=$1 AND d.jkt=$2 AND d.revision=$3 AND af.floor>0 AND df.floor>0`,
		ref.TargetDevice, ref.KeyThumbprint, ref.Revision, enrollment.MaxRouteDiagnosticPublicationCiphertext).
		Scan(&p.Reference.TargetDevice, &p.Reference.KeyThumbprint, &p.Reference.Revision, &p.Ciphertext,
			&p.GrantHash, &p.PublicationGrantHash, &p.AccountEnabled, &p.DeviceActive, &p.DeviceApproved, &p.AccountUntilMs,
			&p.SecurityEpoch, &p.RevocationFloor, &p.EnvelopeHash, &p.Outcome, &p.ActivationRevision, &p.ActiveRevision,
			&p.Generation, &p.ActivatedAtMs, &p.OfflineUntilMs)
	if err == nil && p.SecurityEpoch != f.owner.base.head.Load() {
		err = enrollment.ErrDenied
	}
	return p, err
}
func (f *routeConfigFixture) candidate(t *testing.T) routeConfigCandidate {
	t.Helper()
	rows, err := f.approver.candidates(t.Context(), f.at)
	if err != nil || len(rows) != 1 {
		t.Fatal("one restricted candidate", len(rows), err)
	}
	return rows[0]
}
func (f *routeConfigFixture) approve(t *testing.T, c routeConfigCandidate) (RouteDiagnosticApprovalView, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	started := time.Now()
	return f.approver.approve(ctx, c, func() time.Time { return f.at.Add(time.Since(started)) })
}
func (f *routeConfigFixture) state(t *testing.T, proofs, approvals, audits int) {
	t.Helper()
	var p, a, n int
	if err := fixtureOwner.QueryRow(`SELECT (SELECT count(*) FROM managed_support_route_diagnostic_proofs),(SELECT count(*) FROM managed_support_route_diagnostic_approvals),(SELECT count(*) FROM catalog_audit WHERE action='support.route-diagnostic.approve')`).Scan(&p, &a, &n); err != nil || p != proofs || a != approvals || n != audits {
		t.Fatal("atomic CONFIG custody", p, a, n, err)
	}
}
func (f *routeConfigFixture) compact(t *testing.T) []byte {
	t.Helper()
	var raw []byte
	if err := fixtureOwner.QueryRow(`SELECT approval FROM managed_support_route_diagnostic_approvals`).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestRouteDiagnosticConfigJoinsAdmissionWithoutPublicationKey(t *testing.T) {
	f := newRouteConfigFixture(t)
	c := f.candidate(t)
	defer c.clear()
	var cipher []byte
	if err := fixtureOwner.QueryRow(`SELECT publication FROM identity_devices WHERE id=$1`, c.command.TargetDevice).Scan(&cipher); err != nil {
		t.Fatal(err)
	}
	defer clear(cipher)
	if _, err := f.approver.p.Store.Open(cipher, "publication/v1/"+c.command.TargetDevice+"/"+strconv.FormatInt(c.command.RouteRef.PolicyRevision, 10)); err == nil {
		t.Fatal("CONFIG received enrollment decryption capability")
	}
	if f.approver.p.Key.PublicKey.Equal(&f.owner.base.issuer.PolicyKey.PublicKey) {
		t.Fatal("fixture did not separate signers")
	}
	if err := f.approver.RunOnce(t.Context(), f.at); err != nil {
		t.Fatal(err)
	}
	f.state(t, 0, 1, 1)
	raw := f.compact(t)
	defer clear(raw)
	if _, err := policy.VerifySupportRouteDiagnosticApproval(string(raw), c.command, contract.OperatorBinding{RequesterHash: c.actor, GrantIncarnation: c.incarnation, UntilMs: c.until}, f.approver.p.Roots, f.at.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	tx, err := fixtureOwner.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	for _, definition := range SupportRouteDiagnosticOwnerDefinitions() {
		if _, err = tx.ExecContext(t.Context(), definition); err != nil {
			t.Fatal("explicit repeat upgrade", err)
		}
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(raw, f.compact(t)) {
		t.Fatal("owner upgrade replaced first CONFIG bytes")
	}
	if err := f.approver.RunOnce(t.Context(), f.at.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	f.state(t, 0, 1, 1)
}

func TestRouteDiagnosticConfigRejectsProofAndVerifierSubstitution(t *testing.T) {
	for _, mode := range []string{"ciphertext", "body-hash", "incarnation", "mfa", "config-roots", "config-key", "nil", "unavailable", "holder", "route", "count", "deadline"} {
		t.Run(mode, func(t *testing.T) {
			f := newRouteConfigFixture(t)
			c := f.candidate(t)
			defer c.clear()
			switch mode {
			case "ciphertext":
				c.proof[len(c.proof)-1] ^= 1
			case "body-hash":
				c.bodyHash = identity.Hash([]byte("foreign fixture body"))
			case "incarnation":
				c.incarnation++
			case "mfa":
				f.v.p.AuthTime = f.at.Add(-time.Hour).Unix()
			case "config-roots":
				f.approver.p.Roots = f.owner.base.issuer.PolicyRoots
			case "config-key":
				f.approver.p.Key = f.owner.base.issuer.PolicyKey
			case "nil":
				f.approver.activation = nil
			default:
				f.approver.activation = routeActivationFunc(func(ctx context.Context, e RouteDiagnosticActivationEvidence, at time.Time) (contract.LiveBinding, error) {
					v, err := f.verifyActivation(ctx, e, at)
					if err != nil {
						return v, err
					}
					switch mode {
					case "unavailable":
						return v, errors.New("synthetic verifier unavailable")
					case "holder":
						v.KeyThumbprint = identity.Hash([]byte("foreign holder"))
					case "route":
						v.RouteRef.ProfileRevision++
					case "count":
						v.CheckCount++
					case "deadline":
						v.UntilMs++
					}
					return v, nil
				})
			}
			if _, err := f.approve(t, c); err == nil {
				t.Fatal("invalid verifier/original became authority")
			}
			f.state(t, 1, 0, 0)
		})
	}
}

func TestRouteDiagnosticConfigKeepsFirstApprovalAcrossConcurrentRetry(t *testing.T) {
	f := newRouteConfigFixture(t)
	c := f.candidate(t)
	defer c.clear()
	var wg sync.WaitGroup
	views := make([]RouteDiagnosticApprovalView, 2)
	errs := make([]error, 2)
	for i := range 2 {
		wg.Go(func() { views[i], errs[i] = f.approve(t, c) })
	}
	wg.Wait()
	if errs[0] != nil || errs[1] != nil || views[0] != views[1] {
		t.Fatal("concurrent first approval", errs)
	}
	f.state(t, 0, 1, 1)
	first := f.compact(t)
	defer clear(first)
	f.approver.p.Key = nil
	f.at = f.at.Add(time.Second)
	if retry, err := f.approve(t, c); err != nil || retry != views[0] || !bytes.Equal(first, f.compact(t)) {
		t.Fatal("no-signer retry changed first bytes", err)
	}
	f.state(t, 0, 1, 1)
}

func TestRouteDiagnosticConfigRejectsExpiredAndRegrantedAuthority(t *testing.T) {
	for _, mode := range []string{"expired", "regrant", "device", "epoch", "activation"} {
		t.Run(mode, func(t *testing.T) {
			f := newRouteConfigFixture(t)
			c := f.candidate(t)
			defer c.clear()
			var err error
			switch mode {
			case "expired":
				f.at = time.UnixMilli(c.until)
			case "regrant":
				_, err = fixtureOwner.Exec(`UPDATE catalog_acl SET expires=expires+1 WHERE action='support.route-diagnostic.request'`)
			case "device":
				_, err = fixtureOwner.Exec(`UPDATE identity_devices SET approved=false WHERE id=$1`, c.command.TargetDevice)
			case "epoch":
				f.owner.base.head.Add(1)
			case "activation":
				_, err = fixtureOwner.Exec(`UPDATE identity_policy_activation SET policy_revision=policy_revision+1,outcome='rolled_back',active_policy_revision=0,received_at_ms=received_at_ms+1 WHERE device=$1`, c.command.TargetDevice)
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, err = f.approve(t, c); err == nil {
				t.Fatal("withdrawn authority approved")
			}
			f.state(t, 1, 0, 0)
		})
	}
}

func TestRouteDiagnosticConfigRollsBackAuditAndProofConsumption(t *testing.T) {
	for _, mode := range []string{"audit-drop", "audit-rewrite", "proof-drop", "deferred"} {
		t.Run(mode, func(t *testing.T) {
			f := newRouteConfigFixture(t)
			c := f.candidate(t)
			defer c.clear()
			body := `IF NEW.action='support.route-diagnostic.approve' THEN RETURN NULL; END IF; RETURN NEW;`
			table := "catalog_audit"
			timing := "BEFORE INSERT"
			prefix := "CREATE TRIGGER"
			if mode == "audit-rewrite" {
				body = `IF NEW.action='support.route-diagnostic.approve' THEN NEW.after_hash:=repeat('A',43); END IF; RETURN NEW;`
			}
			if mode == "proof-drop" {
				body = `RETURN NULL;`
				table = "managed_support_route_diagnostic_proofs"
				timing = "BEFORE DELETE"
			}
			if mode == "deferred" {
				body = `IF NEW.action='support.route-diagnostic.approve' THEN RAISE EXCEPTION 'synthetic CONFIG commit failure'; END IF; RETURN NEW;`
				timing = "AFTER INSERT"
				prefix = "CREATE CONSTRAINT TRIGGER"
			}
			if _, err := fixtureOwner.Exec(`CREATE FUNCTION route_config_fixture_failure() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN ` + body + ` END $$`); err != nil {
				t.Fatal(err)
			}
			deferred := ""
			if mode == "deferred" {
				deferred = " DEFERRABLE INITIALLY DEFERRED"
			}
			if _, err := fixtureOwner.Exec(prefix + ` route_config_fixture_failure ` + timing + ` ON ` + table + deferred + ` FOR EACH ROW EXECUTE FUNCTION route_config_fixture_failure()`); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if _, err := fixtureOwner.Exec(`DROP TRIGGER route_config_fixture_failure ON ` + table + `; DROP FUNCTION route_config_fixture_failure()`); err != nil {
					t.Error(err)
				}
			})
			if _, err := f.approve(t, c); err == nil {
				t.Fatal("partial CONFIG custody committed")
			}
			f.state(t, 1, 0, 0)
		})
	}
}

func TestRouteDiagnosticConfigFencesDispatchDelayAndDurableCommit(t *testing.T) {
	f := newRouteConfigFixture(t)
	c := f.candidate(t)
	defer c.clear()
	f.approver.head = func(ctx context.Context) (int64, error) {
		var n int
		if err := fixtureOwner.QueryRowContext(ctx, `SELECT count(*) FROM managed_support_route_diagnostic_approvals`).Scan(&n); err != nil {
			return 0, err
		}
		if n > 0 {
			return f.owner.base.head.Load() + 1, nil
		}
		return f.owner.base.head.Load(), nil
	}
	if _, err := f.approve(t, c); !errors.Is(err, enrollment.ErrUnavailable) {
		t.Fatal("stale postcommit success", err)
	}
	f.state(t, 0, 1, 1)
	f.approver.head = f.owner.base.epoch
	first := f.compact(t)
	defer clear(first)
	var approved int64
	if err := fixtureOwner.QueryRow(`SELECT approved_at_ms FROM managed_support_route_diagnostic_approvals`).Scan(&approved); err != nil {
		t.Fatal(err)
	}
	raw, err := f.approver.p.Store.Open(c.proof, routeDiagnosticAdmissionAAD(c.command.CommandID))
	if err != nil {
		t.Fatal(err)
	}
	defer clear(raw)
	var receipt invitation.Receipt
	if identity.DecodeConfiguration(raw, &receipt) != nil {
		t.Fatal("original fixture receipt")
	}
	defer clear(receipt.Body)
	scope, err := verifyRouteDiagnosticOperator(t.Context(), f.v, receipt, f.control.Origin, f.control.AssuranceACR, f.at)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := fixtureSigner.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	anchor := time.UnixMilli(approved - 150)
	if _, err = tx.ExecContext(t.Context(), `SELECT pg_sleep(0.35)`); err != nil {
		t.Fatal(err)
	}
	view, err := f.approver.fence(t.Context(), tx, c, scope, anchor)
	defer clear(view.compact)
	if err != nil || !bytes.Equal(first, view.compact) || view.approved != approved {
		t.Fatal("dispatch delay lost first approval", err)
	}
	if err = tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	f.at = time.UnixMilli(approved + 750)
	f.approver.p.Key = nil
	if _, err = f.approve(t, c); err != nil {
		t.Fatal("durable exact retry unavailable", err)
	}
	f.state(t, 0, 1, 1)
}

func TestRouteDiagnosticConfigRestrictsRolesAndRequiresVerifier(t *testing.T) {
	f := newRouteConfigFixture(t)
	if _, err := NewRouteDiagnosticConfigApprover(t.Context(), f.approver.p, f.owner.base.epoch, nil); err == nil {
		t.Fatal("missing independent verifier enabled CONFIG")
	}
	for _, db := range []*sql.DB{fixtureOwner, fixtureControl, fixtureDevice, fixtureSourceWorker} {
		p := *f.approver.p
		var err error
		p.Store, err = enrollment.NewStore(db, bytes.Repeat([]byte{91}, 32))
		if err != nil {
			t.Fatal(err)
		}
		if _, err = NewRouteDiagnosticConfigApprover(t.Context(), &p, f.owner.base.epoch, f.approver.activation); err == nil {
			t.Fatal("wrong process role enabled CONFIG")
		}
	}
	for _, query := range []string{`SELECT receipt FROM managed_support_route_diagnostic_proofs`, `SELECT * FROM managed_support_route_control_authority(NULL,NULL,1,1,1)`, `SELECT * FROM managed_support_route_control_candidate(NULL,NULL,NULL,NULL,NULL,1,2,1,1)`} {
		if _, err := fixtureSigner.Exec(query); err == nil {
			t.Fatal("CONFIG reached private/CONTROL custody")
		}
	}
	var count int
	if err := fixtureOwner.QueryRow(`SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='public' AND p.proname LIKE 'managed_support_route_config_%' AND has_function_privilege('syn443_identity_publisher',p.oid,'EXECUTE')`).Scan(&count); err != nil || count != 3 {
		t.Fatal("fixed CONFIG capabilities", count, err)
	}
	c := f.candidate(t)
	defer c.clear()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	f.approver.activation = routeActivationFunc(func(check context.Context, e RouteDiagnosticActivationEvidence, at time.Time) (contract.LiveBinding, error) {
		deadline, bounded := check.Deadline()
		if !bounded || time.Until(deadline) > 2*time.Second {
			t.Fatal("unbounded independent verifier")
		}
		live, err := f.verifyActivation(check, e, at)
		cancel()
		return live, err
	})
	started := time.Now()
	if _, err := f.approver.approve(ctx, c, func() time.Time { return f.at.Add(time.Since(started)) }); err == nil {
		t.Fatal("late successful verifier response authorized a write")
	}
	f.state(t, 1, 0, 0)
}
