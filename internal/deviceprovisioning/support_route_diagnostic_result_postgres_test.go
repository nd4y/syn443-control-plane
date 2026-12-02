//go:build postgres

package deviceprovisioning

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
	"github.com/nd4y/syn443-control-plane/internal/supportdiagnostic/contract"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusauthority"
)

type routeResultFixture struct {
	*routeDeviceFixture
	reader             *RouteDiagnosticResultReader
	readerActor        string
	readNow            time.Time
	accepted, retained int64
	original           []byte
}

func newRouteResultFixture(t *testing.T) *routeResultFixture {
	t.Helper()
	d := newRouteDeviceFixture(t, true)
	d.offer(t)
	result := d.result(t)
	reply := d.post(t, contract.DeviceResultPath, result)
	if reply.Code != http.StatusOK {
		t.Fatal("actual first DEVICE result", reply.Code)
	}
	if _, err := fixtureOwner.Exec(routeDiagnosticResultReadSchema); err != nil {
		t.Fatal("explicit owner reader definition", err)
	}
	f := &routeResultFixture{routeDeviceFixture: d, readNow: d.current().Add(time.Second), original: bytes.Clone(result)}
	if err := fixtureOwner.QueryRow(`SELECT r.accepted_at_ms,c.retention_until_ms FROM managed_support_route_diagnostic_results r
 JOIN managed_support_route_diagnostic_commands c ON c.id=r.command_id WHERE c.id=$1`, d.command.CommandID).Scan(&f.accepted, &f.retained); err != nil {
		t.Fatal(err)
	}
	// A separate OIDC subject, with a distinct exact read grant, not the requester.
	f.v.p.Subject = "synthetic-result-reader"
	f.readerActor = identity.Hash([]byte(f.v.p.Issuer + "\x00" + f.v.p.Subject))
	f.fresh()
	f.grant(t, f.readNow.Add(4*time.Hour))
	f.reset(t, f.owner.base.epoch)
	return f
}
func (f *routeResultFixture) fresh() {
	f.v.p.AuthTime = f.readNow.Unix()
	f.v.p.Expires = f.readNow.Add(time.Hour).Unix()
}
func (f *routeResultFixture) grant(t *testing.T, until time.Time) {
	t.Helper()
	if _, err := fixtureOwner.Exec(`INSERT INTO catalog_acl(actor,action,target_kind,target_id,expires)
 VALUES($1,'support.route-diagnostic.result.read','device',$2,$3)`, f.readerActor, f.command.TargetDevice, until.Unix()); err != nil {
		t.Fatal(err)
	}
}
func (f *routeResultFixture) reset(t *testing.T, head supportstatusauthority.EpochHead) {
	t.Helper()
	var err error
	f.reader, err = NewRouteDiagnosticResultReader(t.Context(), f.control, head, f.owner.base.issuer.ConfigRoots, f.owner.base.issuer.PolicyRoots)
	if err != nil {
		t.Fatal("restricted reader constructor", err)
	}
}
func (f *routeResultFixture) input(t *testing.T, label string) invitation.Receipt {
	t.Helper()
	request := contract.ResultReadRequest{SchemaVersion: 1, Action: contract.Action, TargetDevice: f.command.TargetDevice, CommandID: f.command.CommandID}
	body := routeStoreWire(invitation.Envelope{Version: 1, Action: contract.ReadResultGrant, RequestID: identity.Hash([]byte("synthetic reader " + label)), Payload: routeStoreWire(request)})
	return invitation.Receipt{Token: token, Proof: signed(t, f.key, f.control.Origin+"/v1/control/action", token, "", body, f.readNow), URI: f.control.Origin + "/v1/control/action", Body: body, AcceptedAt: f.readNow.Unix()}
}
func (f *routeResultFixture) read(t *testing.T, label string) (contract.RetainedResultView, error) {
	t.Helper()
	return f.reader.Read(t.Context(), f.input(t, label), f.readNow)
}
func (f *routeResultFixture) audits(t *testing.T) int {
	t.Helper()
	var n int
	if err := fixtureOwner.QueryRow(`SELECT count(*) FROM catalog_audit WHERE action='support.route-diagnostic.result.read'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}
func (f *routeResultFixture) unchanged(t *testing.T) {
	t.Helper()
	var raw []byte
	var accepted int64
	if err := fixtureOwner.QueryRow(`SELECT result,accepted_at_ms FROM managed_support_route_diagnostic_results WHERE command_id=$1`, f.command.CommandID).Scan(&raw, &accepted); err != nil || !bytes.Equal(raw, f.original) || accepted != f.accepted {
		t.Fatal("first result changed", err)
	}
	f.counts(t, 1, 1)
}
func denyRouteResult(t *testing.T, view contract.RetainedResultView, err error) {
	t.Helper()
	if err == nil || !reflect.DeepEqual(view, contract.RetainedResultView{}) {
		t.Fatal("denial exposed retained metadata", err)
	}
}

func TestRouteResultReaderReturnsOriginalObservationAfterCommandExpiry(t *testing.T) {
	f := newRouteResultFixture(t)
	first, err := f.read(t, "first")
	if err != nil {
		t.Fatal(err)
	}
	f.readNow = time.UnixMilli(f.command.ExpiresAtMs + 1000)
	f.fresh()
	// Current publication/activation can change. The retained reply remains the
	// original signed route fingerprint, never relabeled as current live health.
	if _, err = fixtureOwner.Exec(`UPDATE identity_devices SET revision=revision+1,publication=$2 WHERE id=$1`, f.command.TargetDevice, []byte("synthetic replacement encrypted publication")); err != nil {
		t.Fatal(err)
	}
	if _, err = fixtureOwner.Exec(`UPDATE identity_policy_activation SET policy_revision=policy_revision+1,outcome='rolled_back',active_policy_revision=0,received_at_ms=received_at_ms+1 WHERE device=$1`, f.command.TargetDevice); err != nil {
		t.Fatal(err)
	}
	second, err := f.read(t, "historical")
	if err != nil || !reflect.DeepEqual(first, second) || second.Observation != "retained" || second.AcceptedAtMs != f.accepted || second.RetainedUntilMs != f.retained || second.RouteRef != f.command.RouteRef {
		t.Fatal("historical projection renewed or relabeled", err)
	}
	raw, _ := json.Marshal(second)
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || len(fields) != 11 {
		t.Fatal("closed projection fields")
	}
	for _, name := range []string{"permit", "approval", "requestHash", "permitHash", "resultHash", "keyThumbprint", "authorizationBinding", "requester", "target", "url", "current"} {
		if fields[name] != nil {
			t.Fatal("private field projected")
		}
	}
	if f.audits(t) != 2 {
		t.Fatal("every allowed read is audited")
	}
	f.unchanged(t)
}
func TestRouteResultReaderRequiresSeparateExactGrantAndFreshProof(t *testing.T) {
	for _, mode := range []string{"missing", "request-only", "wildcard", "wrong-device", "mfa", "body", "proof-purpose", "replay"} {
		t.Run(mode, func(t *testing.T) {
			f := newRouteResultFixture(t)
			input := f.input(t, mode)
			switch mode {
			case "missing", "request-only", "wildcard", "wrong-device":
				if _, err := fixtureOwner.Exec(`DELETE FROM catalog_acl WHERE actor=$1 AND action='support.route-diagnostic.result.read'`, f.readerActor); err != nil {
					t.Fatal(err)
				}
				if mode != "missing" {
					action, kind, target := contract.ReadResultGrant, "device", f.command.TargetDevice
					if mode == "request-only" {
						action = contract.RequestGrant
					}
					if mode == "wildcard" {
						kind = "*"
						target = "*"
					}
					if mode == "wrong-device" {
						target = "another-route-device-0001"
					}
					if _, err := fixtureOwner.Exec(`INSERT INTO catalog_acl(actor,action,target_kind,target_id,expires) VALUES($1,$2,$3,$4,$5)`, f.readerActor, action, kind, target, f.readNow.Add(time.Hour).Unix()); err != nil {
						t.Fatal(err)
					}
				}
			case "mfa":
				f.v.p.AuthTime = f.readNow.Add(-10 * time.Minute).Unix()
			case "body":
				input.Body = bytes.Replace(input.Body, []byte(f.command.CommandID), []byte(identity.Hash([]byte("other command"))), 1)
			case "proof-purpose":
				input.Proof = signed(t, f.key, f.control.Origin+"/v1/control/other", token, "", input.Body, f.readNow)
			case "replay":
				if _, err := f.reader.Read(t.Context(), input, f.readNow); err != nil {
					t.Fatal(err)
				}
			}
			before := f.audits(t)
			view, err := f.reader.Read(t.Context(), input, f.readNow)
			denyRouteResult(t, view, err)
			if f.audits(t) != before {
				t.Fatal("denied read was allowed")
			}
			f.unchanged(t)
		})
	}
}
func TestRouteResultReaderRejectsWithdrawnOriginalAuthority(t *testing.T) {
	for _, mode := range []string{"account", "device", "grant", "original-regrant", "original-expiry", "floor", "epoch"} {
		t.Run(mode, func(t *testing.T) {
			f := newRouteResultFixture(t)
			var err error
			switch mode {
			case "account":
				_, err = fixtureOwner.Exec(`UPDATE identity_accounts SET enabled=false WHERE owner=$1`, f.owner.base.owner)
			case "device":
				_, err = fixtureOwner.Exec(`UPDATE identity_devices SET active=false WHERE id=$1`, f.command.TargetDevice)
			case "grant":
				_, err = fixtureOwner.Exec(`UPDATE identity_accounts SET grant_hash=$2 WHERE owner=$1`, f.owner.base.owner, identity.Hash([]byte("synthetic new account grant")))
			case "original-regrant":
				_, err = fixtureOwner.Exec(`UPDATE catalog_acl SET expires=expires+1 WHERE action='support.route-diagnostic.request'`)
			case "original-expiry":
				f.readNow = f.owner.now.Add(time.Hour)
				f.fresh()
			case "floor":
				_, err = fixtureOwner.Exec(`UPDATE managed_support_status_device_floors SET floor=floor+1 WHERE device=$1`, f.command.TargetDevice)
			case "epoch":
				f.owner.base.head.Add(1)
			}
			if err != nil {
				t.Fatal(err)
			}
			view, err := f.read(t, mode)
			denyRouteResult(t, view, err)
			if f.audits(t) != 0 {
				t.Fatal("withdrawn read audited as allowed")
			}
			f.unchanged(t)
		})
	}
}
func TestRouteResultReaderRequiresOriginalSignaturesAndAuditCustody(t *testing.T) {
	for _, mode := range []string{"config-root", "policy-root", "request-audit", "approval-audit", "permit-audit", "delivery-audit", "result-audit", "altered-result-audit"} {
		t.Run(mode, func(t *testing.T) {
			f := newRouteResultFixture(t)
			switch mode {
			case "config-root":
				f.reader.configs = map[string]*ecdsa.PublicKey{"foreign-config": &f.key.PublicKey}
			case "policy-root":
				f.reader.policies = map[string]*ecdsa.PublicKey{"foreign-policy": &f.key.PublicKey}
			default:
				names := map[string]string{"request-audit": contract.RequestGrant, "approval-audit": "support.route-diagnostic.approve", "permit-audit": "support.route-diagnostic.issue", "delivery-audit": "support.route-diagnostic.deliver", "result-audit": "support.route-diagnostic.result.accept", "altered-result-audit": "support.route-diagnostic.result.accept"}
				// Disposable owner corruption only; no successful custody is owner seeded.
				query := `DELETE FROM catalog_audit WHERE action=$1`
				if mode == "altered-result-audit" {
					query = `UPDATE catalog_audit SET after_hash='synthetic altered digest' WHERE action=$1`
				}
				if _, err := fixtureOwner.Exec(query, names[mode]); err != nil {
					t.Fatal(err)
				}
			}
			view, err := f.read(t, mode)
			denyRouteResult(t, view, err)
			if f.audits(t) != 0 {
				t.Fatal("unverified custody disclosed")
			}
			f.unchanged(t)
		})
	}
}
func TestRouteResultReaderEnforcesExclusiveRetentionAndDispatchTime(t *testing.T) {
	// Extend the initial synthetic operator grant BEFORE admission. Do not alter
	// an existing incarnation, retained row, signature or immutable deadline.
	if _, err := fixtureOwner.Exec(`CREATE FUNCTION route_result_fixture_initial_grant() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN
 IF NEW.action='support.route-diagnostic.request' THEN NEW.expires:=NEW.expires+7200; END IF;RETURN NEW;END$$;
 CREATE TRIGGER route_result_fixture_initial_grant BEFORE INSERT ON catalog_acl FOR EACH ROW EXECUTE FUNCTION route_result_fixture_initial_grant()`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := fixtureOwner.Exec(`DROP TRIGGER route_result_fixture_initial_grant ON catalog_acl;DROP FUNCTION route_result_fixture_initial_grant()`); err != nil {
			t.Error(err)
		}
	})
	f := newRouteResultFixture(t)
	f.readNow = time.UnixMilli(f.retained - 10000)
	f.fresh()
	if _, err := f.read(t, "before-retention"); err != nil {
		t.Fatal("retention, not old policy/command TTL", err)
	}
	f.readNow = time.UnixMilli(f.retained)
	f.fresh()
	view, err := f.read(t, "retention-equality")
	denyRouteResult(t, view, err)
	tx, err := fixtureControl.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	anchor := time.UnixMilli(f.retained - 150)
	if _, err = tx.Exec(`SELECT pg_sleep(0.35)`); err != nil {
		t.Fatal(err)
	}
	_, err = routeResultReadSQL(t.Context(), tx, routeResultScope{actor: f.readerActor, device: f.command.TargetDevice, id: f.command.CommandID, epoch: f.owner.base.head.Load(), anchor: anchor.UnixMilli(), until: anchor.Add(time.Second).UnixMilli()}, false)
	if err == nil {
		t.Fatal("pre-function dispatch renewed retention")
	}
	if f.audits(t) != 1 {
		t.Fatal("expired attempt exposed result")
	}
	f.unchanged(t)
}
func TestRouteResultReaderRollsBackProofAndAuditOnFailure(t *testing.T) {
	f := newRouteResultFixture(t)
	if _, err := fixtureOwner.Exec(`CREATE FUNCTION route_result_fixture_audit_fail() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN
 IF NEW.action='support.route-diagnostic.result.read' THEN RAISE EXCEPTION 'synthetic read audit failure'; END IF;RETURN NEW;END$$;
 CREATE TRIGGER route_result_fixture_audit_fail BEFORE INSERT ON catalog_audit FOR EACH ROW EXECUTE FUNCTION route_result_fixture_audit_fail()`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := fixtureOwner.Exec(`DROP TRIGGER IF EXISTS route_result_fixture_audit_fail ON catalog_audit;DROP FUNCTION IF EXISTS route_result_fixture_audit_fail()`); err != nil {
			t.Error(err)
		}
	})
	input := f.input(t, "audit-failure")
	view, err := f.reader.Read(t.Context(), input, f.readNow)
	denyRouteResult(t, view, err)
	var proofs int
	if err = fixtureOwner.QueryRow(`SELECT count(*) FROM catalog_proofs WHERE actor=$1`, f.readerActor).Scan(&proofs); err != nil || proofs != 0 || f.audits(t) != 0 {
		t.Fatal("failed read retained proof/audit", err)
	}
	if _, err = fixtureOwner.Exec(`DROP TRIGGER route_result_fixture_audit_fail ON catalog_audit`); err != nil {
		t.Fatal(err)
	}
	if _, err = f.reader.Read(t.Context(), input, f.readNow); err != nil {
		t.Fatal("rolled back exact proof could not retry", err)
	}
	if f.audits(t) != 1 {
		t.Fatal("retry audit")
	}
	f.unchanged(t)
}
func TestRouteResultReaderWithholdsPostcommitRegrantEpochAndDeadline(t *testing.T) {
	for _, mode := range []string{"reader-revoke", "reader-regrant", "original-regrant", "epoch", "deadline"} {
		t.Run(mode, func(t *testing.T) {
			f := newRouteResultFixture(t)
			if mode == "deadline" {
				f.readNow = time.Unix(f.readNow.Unix()+2, 0).Add(-time.Second)
				f.fresh()
				if _, err := fixtureOwner.Exec(`UPDATE catalog_acl SET expires=$2 WHERE actor=$1 AND action='support.route-diagnostic.result.read'`, f.readerActor, f.readNow.Add(time.Second).Unix()); err != nil {
					t.Fatal(err)
				}
			}
			var changed atomic.Bool
			head := func(ctx context.Context) (int64, error) {
				var n int
				if err := fixtureOwner.QueryRowContext(ctx, `SELECT count(*) FROM catalog_audit WHERE action='support.route-diagnostic.result.read'`).Scan(&n); err != nil {
					return 0, err
				}
				if n == 1 && changed.CompareAndSwap(false, true) {
					switch mode {
					case "reader-revoke", "reader-regrant":
						if _, err := fixtureOwner.ExecContext(ctx, `DELETE FROM catalog_acl WHERE actor=$1 AND action='support.route-diagnostic.result.read'`, f.readerActor); err != nil {
							return 0, err
						}
						if mode == "reader-regrant" {
							if _, err := fixtureOwner.ExecContext(ctx, `INSERT INTO catalog_acl(actor,action,target_kind,target_id,expires) VALUES($1,'support.route-diagnostic.result.read','device',$2,$3)`, f.readerActor, f.command.TargetDevice, f.readNow.Add(time.Hour).Unix()); err != nil {
								return 0, err
							}
						}
					case "original-regrant":
						if _, err := fixtureOwner.ExecContext(ctx, `UPDATE catalog_acl SET expires=expires+1 WHERE action='support.route-diagnostic.request'`); err != nil {
							return 0, err
						}
					case "epoch":
						f.owner.base.head.Add(1)
					case "deadline":
						if _, err := fixtureOwner.ExecContext(ctx, `SELECT pg_sleep(1.2)`); err != nil {
							return 0, err
						}
					}
				}
				return f.owner.base.head.Load(), nil
			}
			f.reset(t, head)
			view, err := f.read(t, mode)
			denyRouteResult(t, view, err)
			if !changed.Load() || !errors.Is(err, enrollment.ErrUnavailable) || f.audits(t) != 1 {
				t.Fatal("missing durable read attempt with withheld projection", err)
			}
			f.unchanged(t)
		})
	}
}
func TestRouteResultReaderOwnerUpgradeAndRuntimeRolesStayNarrow(t *testing.T) {
	f := newRouteResultFixture(t)
	before, err := f.read(t, "before-upgrade")
	if err != nil {
		t.Fatal(err)
	}
	var original int64
	if err = fixtureOwner.QueryRow(`SELECT incarnation FROM managed_support_route_result_readers WHERE actor=$1`, f.readerActor).Scan(&original); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err = fixtureOwner.Exec(routeDiagnosticResultReadSchema); err != nil {
			t.Fatal(err)
		}
	}
	var again int64
	if err = fixtureOwner.QueryRow(`SELECT incarnation FROM managed_support_route_result_readers WHERE actor=$1`, f.readerActor).Scan(&again); err != nil || again != original {
		t.Fatal("owner reinstall renewed reader", err)
	}
	after, err := f.read(t, "after-upgrade")
	if err != nil || !reflect.DeepEqual(before, after) {
		t.Fatal("owner reinstall changed first projection", err)
	}
	for _, db := range []*sql.DB{fixtureOwner, fixtureDevice, fixtureSigner, fixtureSourceWorker} {
		c := *f.control
		c.Store = &enrollment.Store{DB: db}
		if _, err := NewRouteDiagnosticResultReader(t.Context(), &c, f.owner.base.epoch, f.owner.base.issuer.ConfigRoots, f.owner.base.issuer.PolicyRoots); err == nil {
			t.Fatal("foreign role constructed reader")
		}
	}
	for _, db := range []*sql.DB{fixtureControl, fixtureDevice, fixtureSigner, fixtureSourceWorker} {
		queries := []string{`SELECT result FROM managed_support_route_diagnostic_results`, `SELECT * FROM managed_support_route_result_readers`,
			`SELECT nextval('managed_support_route_result_reader_sequence')`, `SELECT * FROM managed_support_route_result_locked(NULL,NULL,NULL,1,1,2)`}
		if db != fixtureControl {
			queries = append(queries, `SELECT * FROM managed_support_route_result_read(NULL,NULL,NULL,1,1,2,NULL,NULL)`, `SELECT * FROM managed_support_route_result_fence(NULL,NULL,NULL,1,1,2)`)
		}
		for _, q := range queries {
			_, err := db.Exec(q)
			var pgErr *pgconn.PgError
			if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
				t.Fatal("raw/foreign access", err)
			}
		}
	}
	// No constructor call installed a public action or modified existing dispatch.
	if reply := f.callReceipt(f.input(t, "unregistered")); reply.Code == http.StatusOK {
		t.Fatal("reader unexpectedly registered in catalog")
	}
	f.unchanged(t)
}
