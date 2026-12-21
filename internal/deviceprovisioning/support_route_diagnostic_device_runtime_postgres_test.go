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
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/supportdiagnostic/contract"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusauthority"
)

type routeDeviceFixture struct {
	*routePolicyFixture
	api                           *enrollment.API
	store                         *enrollment.Store
	head                          supportstatusauthority.EpochHead
	current                       func() time.Time
	session, access, nonce, grant string
}

func newRouteDeviceFixture(t *testing.T, issued bool) *routeDeviceFixture {
	t.Helper()
	p := newRoutePolicyFixture(t, true)
	if issued {
		if _, made, err := p.issue(t); err != nil || !made {
			t.Fatal("restricted first POLICY", err)
		}
		p.advancePolicy(t)
	}
	if _, err := fixtureOwner.Exec(routeDiagnosticDeviceSchema); err != nil {
		t.Fatal("explicit owner DEVICE definition", err)
	}
	f := &routeDeviceFixture{routePolicyFixture: p, session: "route-device-session-0001", access: "synthetic-route-device-access-token", nonce: "synthetic-route-device-nonce"}
	f.head = f.owner.base.epoch
	// Disposable identity/session bootstrap only. Command, CONFIG, POLICY,
	// delivery, result and audit rows come from the real restricted producers.
	if err := fixtureOwner.QueryRow(`SELECT grant_hash FROM identity_accounts WHERE owner=$1`, f.owner.base.owner).Scan(&f.grant); err != nil {
		t.Fatal(err)
	}
	if _, err := fixtureOwner.Exec(`INSERT INTO identity_sessions(id,device,access_hash,refresh_hash,access_until,refresh_until,generation,nonce)
  VALUES($1,$2,$3,$4,$5,$6,1,$7)`, f.session, f.command.TargetDevice, identity.Hash([]byte(f.access)), identity.Hash([]byte("synthetic-route-refresh-token")), f.at.Add(time.Hour).Unix(), f.at.Add(2*time.Hour).Unix(), f.nonce); err != nil {
		t.Fatal(err)
	}
	var err error
	f.store, err = enrollment.NewStore(fixtureDevice, bytes.Repeat([]byte{83}, 32))
	if err != nil {
		t.Fatal(err)
	}
	f.api, err = enrollment.NewAPI(f.store, nil, "https://api.example.invalid", f.owner.base.issuer.PolicyRoots, false)
	if err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	f.current = func() time.Time { return f.at.Add(time.Since(started)) }
	f.api.Clock = f.current
	if err = f.api.InstallSupportRouteDiagnostic(t.Context(), func(ctx context.Context) (int64, error) { return f.head(ctx) }, f.owner.base.issuer.ConfigRoots); err != nil {
		t.Fatal("restricted explicit install", err)
	}
	return f
}
func (f *routeDeviceFixture) proof(t *testing.T, path string, raw []byte) string {
	t.Helper()
	return signed(t, f.owner.base.phone, f.api.Origin+path, f.access, f.nonce, raw, f.current())
}
func (f *routeDeviceFixture) send(path string, raw []byte, proof string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, f.api.Origin+path, bytes.NewReader(raw))
	req.RemoteAddr = "127.0.0.1:49002"
	req.Header.Set("Authorization", "DPoP "+f.access)
	req.Header.Set("DPoP", proof)
	req.Header.Set("Content-Type", "application/json")
	reply := httptest.NewRecorder()
	f.api.ServeHTTP(reply, req)
	return reply
}
func (f *routeDeviceFixture) post(t *testing.T, path string, raw []byte) *httptest.ResponseRecorder {
	t.Helper()
	return f.send(path, raw, f.proof(t, path, raw))
}
func (f *routeDeviceFixture) offer(t *testing.T) contract.DeviceOffer {
	t.Helper()
	reply := f.post(t, contract.DeviceOfferPath, []byte("{}"))
	offer, err := contract.DecodeDeviceOffer(reply.Body.Bytes())
	var fields map[string]json.RawMessage
	if reply.Code != 200 || err != nil || json.Unmarshal(reply.Body.Bytes(), &fields) != nil || len(fields) != 2 || offer.Command != f.command {
		t.Fatal("closed real DEVICE offer", reply.Code, err)
	}
	return offer
}
func (f *routeDeviceFixture) result(t *testing.T) []byte {
	t.Helper()
	hash, err := contract.CommandHash(f.command)
	if err != nil {
		t.Fatal(err)
	}
	return routeStoreWire(contract.Result{SchemaVersion: 1, Action: contract.Action, CommandID: f.command.CommandID, RequestHash: hash,
		PermitHash: identity.Hash(f.policyBytes(t)), Outcome: "TRUE", Checks: []contract.CheckResult{{Outcome: "TRUE", Code: "ok"}}})
}
func (f *routeDeviceFixture) counts(t *testing.T, deliveries, results int) {
	t.Helper()
	var d, r int
	var state string
	if err := fixtureOwner.QueryRow(`SELECT(SELECT count(*) FROM managed_support_route_diagnostic_deliveries WHERE command_id=$1),
 (SELECT count(*) FROM managed_support_route_diagnostic_results WHERE command_id=$1),state FROM managed_support_route_diagnostic_commands WHERE id=$1`, f.command.CommandID).Scan(&d, &r, &state); err != nil || d != deliveries || r != results || (state == "completed") != (results == 1) {
		t.Fatal("durable DEVICE counts", d, r, state, err)
	}
}
func (f *routeDeviceFixture) args(at time.Time) []any {
	return []any{f.command.TargetDevice, f.command.KeyThumbprint, f.grant, f.session, int64(1), f.owner.base.head.Load(), at.UnixMilli()}
}
func routeDeviceDenied(t *testing.T, reply *httptest.ResponseRecorder) {
	t.Helper()
	if reply.Code != 401 && reply.Code != 403 && reply.Code != 503 {
		t.Fatal("expected opaque denial", reply.Code)
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(reply.Body.Bytes(), &fields) != nil || len(fields) != 1 || fields["code"] == nil {
		t.Fatal("denial exposed route data")
	}
}

func TestRouteDiagnosticDeviceJoinsRestrictedProducersAndExactHTTPReceipt(t *testing.T) {
	f := newRouteDeviceFixture(t, true)
	firstConfig := f.compact(t)
	firstPermit := f.policyBytes(t)
	offer := f.offer(t)
	again := f.offer(t)
	if offer != again || !bytes.Equal([]byte(offer.Permit), firstPermit) {
		t.Fatal("first offer replaced")
	}
	raw := f.result(t)
	reply := f.post(t, contract.DeviceResultPath, raw)
	receipt, err := contract.DecodeDeviceReceipt(reply.Body.Bytes())
	var fields map[string]json.RawMessage
	if reply.Code != 200 || err != nil || json.Unmarshal(reply.Body.Bytes(), &fields) != nil || len(fields) != 6 || receipt.ResultHash != identity.Hash(raw) || receipt.AcceptedAtMs > f.current().UnixMilli() {
		t.Fatal("closed first receipt", reply.Code, err)
	}
	retry := f.post(t, contract.DeviceResultPath, raw)
	if retry.Code != 200 || !bytes.Equal(reply.Body.Bytes(), retry.Body.Bytes()) {
		t.Fatal("exact retry replaced first receipt", retry.Code)
	}
	var stored, wire, firstOffer []byte
	var delivered, accepted int64
	var auditCount int
	if err = fixtureOwner.QueryRow(`SELECT r.result,r.receipt,d.offer,d.delivered_at_ms,r.accepted_at_ms,
  (SELECT count(*) FROM catalog_audit WHERE target=$2 AND action IN('support.route-diagnostic.deliver','support.route-diagnostic.result.accept'))
  FROM managed_support_route_diagnostic_results r JOIN managed_support_route_diagnostic_deliveries d USING(command_id) WHERE command_id=$1`, f.command.CommandID, f.command.TargetDevice).
		Scan(&stored, &wire, &firstOffer, &delivered, &accepted, &auditCount); err != nil || !bytes.Equal(stored, raw) || !bytes.Equal(wire, reply.Body.Bytes()) ||
		!bytes.Equal(firstOffer, routeStoreWire(offer)) || accepted < delivered || accepted != receipt.AcceptedAtMs || auditCount != 2 {
		t.Fatal("first bytes and audit custody", err)
	}
	if !bytes.Equal(firstConfig, f.compact(t)) || !bytes.Equal(firstPermit, f.policyBytes(t)) {
		t.Fatal("DEVICE changed producer signatures")
	}
	empty := f.post(t, contract.DeviceOfferPath, []byte("{}"))
	if empty.Code != 204 || empty.Body.Len() != 0 || empty.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("terminal command offered again", empty.Code)
	}
	f.counts(t, 1, 1)
}

func TestRouteDiagnosticDeviceRejectsProofBodyAndResultSubstitution(t *testing.T) {
	f := newRouteDeviceFixture(t, true)
	body := []byte("{}")
	proof := f.proof(t, contract.DeviceOfferPath, body)
	if reply := f.send(contract.DeviceOfferPath, []byte("{ }"), proof); reply.Code != 401 {
		t.Fatal("DPoP body mismatch", reply.Code)
	}
	if reply := f.send(contract.DeviceResultPath, body, proof); reply.Code != 401 {
		t.Fatal("DPoP URI mismatch", reply.Code)
	}
	foreign := signed(t, f.key, f.api.Origin+contract.DeviceOfferPath, f.access, f.nonce, body, f.current())
	routeDeviceDenied(t, f.send(contract.DeviceOfferPath, body, foreign))
	if reply := f.send(contract.DeviceOfferPath, body, proof); reply.Code != 200 {
		t.Fatal("first exact proof", reply.Code)
	}
	if reply := f.send(contract.DeviceOfferPath, body, proof); reply.Code != 401 {
		t.Fatal("proof replay", reply.Code)
	}
	raw := f.result(t)
	var wrong contract.Result
	if json.Unmarshal(raw, &wrong) != nil {
		t.Fatal("fixture result")
	}
	wrong.Checks = append(wrong.Checks, wrong.Checks[0])
	routeDeviceDenied(t, f.post(t, contract.DeviceResultPath, routeStoreWire(wrong)))
	f.counts(t, 1, 0)
	accepted := f.post(t, contract.DeviceResultPath, raw)
	if accepted.Code != 200 {
		t.Fatal("first result", accepted.Code)
	}
	alternative := append([]byte(" \n"), raw...)
	if reply := f.post(t, contract.DeviceResultPath, alternative); reply.Code != 409 {
		t.Fatal("reencoded result accepted", reply.Code)
	}
	retry := f.post(t, contract.DeviceResultPath, raw)
	if retry.Code != 200 || !bytes.Equal(retry.Body.Bytes(), accepted.Body.Bytes()) {
		t.Fatal("conflict changed first receipt")
	}
	f.counts(t, 1, 1)
}

func TestRouteDiagnosticDeviceRevalidatesSessionAndOriginalAuthority(t *testing.T) {
	for _, mode := range []string{"grant-regrant", "floor", "epoch", "activation", "account", "device", "session", "publication", "policy-roots"} {
		t.Run(mode, func(t *testing.T) {
			f := newRouteDeviceFixture(t, true)
			f.offer(t)
			raw := f.result(t)
			if r := f.post(t, contract.DeviceResultPath, raw); r.Code != 200 {
				t.Fatal(r.Code)
			}
			var err error
			switch mode {
			case "grant-regrant":
				_, err = fixtureOwner.Exec(`UPDATE catalog_acl SET expires=expires+1 WHERE action='support.route-diagnostic.request'`)
			case "floor":
				_, err = fixtureOwner.Exec(`UPDATE managed_support_status_device_floors SET floor=floor+1 WHERE device=$1`, f.command.TargetDevice)
			case "epoch":
				f.owner.base.head.Add(1)
			case "activation":
				_, err = fixtureOwner.Exec(`UPDATE identity_policy_activation SET policy_revision=policy_revision+1,outcome='rolled_back',active_policy_revision=0,received_at_ms=received_at_ms+1 WHERE device=$1`, f.command.TargetDevice)
			case "account":
				_, err = fixtureOwner.Exec(`UPDATE identity_accounts SET enabled=false WHERE owner=$1`, f.owner.base.owner)
			case "device":
				_, err = fixtureOwner.Exec(`UPDATE identity_devices SET active=false WHERE id=$1`, f.command.TargetDevice)
			case "session":
				_, err = fixtureOwner.Exec(`UPDATE identity_sessions SET active=false WHERE id=$1`, f.session)
			case "publication":
				_, err = fixtureOwner.Exec(`UPDATE identity_devices SET publication=$2 WHERE id=$1`, f.command.TargetDevice, []byte("synthetic invalid encrypted publication"))
			case "policy-roots":
				f.api, err = enrollment.NewAPI(f.store, nil, f.api.Origin, map[string]*ecdsa.PublicKey{f.owner.base.issuer.PolicyKeyID: &f.key.PublicKey}, false)
				if err == nil {
					f.api.Clock = f.current
					err = f.api.InstallSupportRouteDiagnostic(t.Context(), f.head, f.owner.base.issuer.ConfigRoots)
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			routeDeviceDenied(t, f.post(t, contract.DeviceResultPath, raw))
			f.counts(t, 1, 1)
		})
	}
}

func TestRouteDiagnosticDeviceRequiresFirstDeliveryAndAuditLineage(t *testing.T) {
	t.Run("undelivered", func(t *testing.T) {
		f := newRouteDeviceFixture(t, true)
		routeDeviceDenied(t, f.post(t, contract.DeviceResultPath, f.result(t)))
		f.counts(t, 0, 0)
	})
	for _, stage := range []string{"request", "approve", "issue", "deliver", "result.accept"} {
		t.Run(stage, func(t *testing.T) {
			f := newRouteDeviceFixture(t, true)
			f.offer(t)
			raw := f.result(t)
			results := 0
			if stage == "result.accept" {
				if reply := f.post(t, contract.DeviceResultPath, raw); reply.Code != 200 {
					t.Fatal(reply.Code)
				}
				results = 1
			}
			// Deliberate owner-only damage in a disposable database: normal runtime has
			// no archive/command/audit mutation privilege. Existing bytes remain intact.
			if _, err := fixtureOwner.Exec(`DELETE FROM catalog_audit WHERE action=$1`, "support.route-diagnostic."+stage); err != nil {
				t.Fatal(err)
			}
			routeDeviceDenied(t, f.post(t, contract.DeviceResultPath, raw))
			f.counts(t, 1, results)
		})
	}
}

func TestRouteDiagnosticDeviceSerializesResultAndRollsBackAudit(t *testing.T) {
	t.Run("concurrent", func(t *testing.T) {
		f := newRouteDeviceFixture(t, true)
		f.offer(t)
		raw := f.result(t)
		proofs := []string{f.proof(t, contract.DeviceResultPath, raw), f.proof(t, contract.DeviceResultPath, raw)}
		var wg sync.WaitGroup
		replies := make([]*httptest.ResponseRecorder, 2)
		for i := range 2 {
			wg.Go(func() { replies[i] = f.send(contract.DeviceResultPath, raw, proofs[i]) })
		}
		wg.Wait()
		if replies[0].Code != 200 || replies[1].Code != 200 || !bytes.Equal(replies[0].Body.Bytes(), replies[1].Body.Bytes()) {
			t.Fatal("concurrent first result", replies[0].Code, replies[1].Code)
		}
		f.counts(t, 1, 1)
	})
	for _, mode := range []string{"drop", "rewrite", "deferred"} {
		t.Run(mode, func(t *testing.T) {
			f := newRouteDeviceFixture(t, true)
			f.offer(t)
			body := `IF NEW.action='support.route-diagnostic.result.accept' THEN RETURN NULL; END IF;RETURN NEW;`
			prefix := "CREATE TRIGGER"
			timing := "BEFORE INSERT"
			deferred := ""
			if mode == "rewrite" {
				body = `IF NEW.action='support.route-diagnostic.result.accept' THEN NEW.after_hash:=repeat('A',43); END IF;RETURN NEW;`
			}
			if mode == "deferred" {
				body = `IF NEW.action='support.route-diagnostic.result.accept' THEN RAISE EXCEPTION 'synthetic DEVICE commit failure'; END IF;RETURN NEW;`
				prefix = "CREATE CONSTRAINT TRIGGER"
				timing = "AFTER INSERT"
				deferred = " DEFERRABLE INITIALLY DEFERRED"
			}
			if _, err := fixtureOwner.Exec(`CREATE FUNCTION route_device_fixture_fail() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN ` + body + ` END$$;` +
				prefix + ` route_device_fixture_fail ` + timing + ` ON catalog_audit` + deferred + ` FOR EACH ROW EXECUTE FUNCTION route_device_fixture_fail()`); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if _, err := fixtureOwner.Exec(`DROP TRIGGER route_device_fixture_fail ON catalog_audit;DROP FUNCTION route_device_fixture_fail()`); err != nil {
					t.Error(err)
				}
			})
			routeDeviceDenied(t, f.post(t, contract.DeviceResultPath, f.result(t)))
			f.counts(t, 1, 0)
		})
	}
}

func TestRouteDiagnosticDeviceClockCoversDispatchAndExclusiveExpiry(t *testing.T) {
	t.Run("dispatch-before-first-sql", func(t *testing.T) {
		f := newRouteDeviceFixture(t, true)
		var issued, until int64
		if err := fixtureOwner.QueryRow(`SELECT issued_at_ms,expires_at_ms FROM managed_support_route_diagnostic_permits WHERE command_id=$1`, f.command.CommandID).Scan(&issued, &until); err != nil {
			t.Fatal(err)
		}
		for _, expired := range []bool{false, true} {
			tx, err := fixtureDevice.BeginTx(t.Context(), nil)
			if err != nil {
				t.Fatal(err)
			}
			anchor := time.UnixMilli(issued - 150)
			if expired {
				anchor = time.UnixMilli(until - 150)
			}
			// Finite real PostgreSQL dispatch delay before entering any definer. An
			// anchor reset inside the function would invert both expected outcomes.
			if _, err = tx.Exec(`SELECT pg_sleep(0.35)`); err != nil {
				t.Fatal(err)
			}
			args := append(f.args(anchor), f.command.CommandID, false)
			var state string
			err = tx.QueryRow(`SELECT state FROM managed_support_route_device_lock($1,$2,$3,$4,$5,$6,$7,$8,$9)`, args...).Scan(&state)
			if !expired && (err != nil || state != "requested") {
				t.Fatal("dispatch made first permit future", err)
			}
			if expired && err == nil {
				t.Fatal("dispatch renewed expired authority")
			}
			if rollback := tx.Rollback(); rollback != nil {
				t.Fatal(rollback)
			}
		}
		f.counts(t, 0, 0)
	})
	t.Run("equality-no-historical-replay", func(t *testing.T) {
		f := newRouteDeviceFixture(t, true)
		f.offer(t)
		raw := f.result(t)
		if r := f.post(t, contract.DeviceResultPath, raw); r.Code != 200 {
			t.Fatal(r.Code)
		}
		var until int64
		if err := fixtureOwner.QueryRow(`SELECT expires_at_ms FROM managed_support_route_diagnostic_permits WHERE command_id=$1`, f.command.CommandID).Scan(&until); err != nil {
			t.Fatal(err)
		}
		f.at = time.UnixMilli(until)
		routeDeviceDenied(t, f.post(t, contract.DeviceResultPath, raw))
		f.counts(t, 1, 1)
	})
}

func TestRouteDiagnosticDevicePostcommitWithholdsRotatedAuthority(t *testing.T) {
	for _, mode := range []string{"epoch", "postcommit-deadline", "generation", "grant", "empty-generation"} {
		t.Run(mode, func(t *testing.T) {
			f := newRouteDeviceFixture(t, mode != "empty-generation")
			if mode != "empty-generation" {
				f.offer(t)
			}
			transient := mode == "epoch" || mode == "postcommit-deadline"
			var switched, expired atomic.Bool
			var calls atomic.Int32
			observe := func(head supportstatusauthority.EpochHead) supportstatusauthority.EpochHead {
				return func(ctx context.Context) (int64, error) {
					calls.Add(1)
					epoch, err := head(ctx)
					if errors.Is(ctx.Err(), context.DeadlineExceeded) {
						expired.Store(true)
					}
					return epoch, err
				}
			}
			f.head = observe(func(ctx context.Context) (int64, error) {
				// This independent connection cannot see the result before COMMIT.
				var committed int
				var row *sql.Row
				if mode == "empty-generation" {
					row = fixtureOwner.QueryRowContext(ctx, `SELECT count(*) FROM identity_replays`)
				} else {
					row = fixtureOwner.QueryRowContext(ctx, `SELECT count(*) FROM managed_support_route_diagnostic_results WHERE command_id=$1`, f.command.CommandID)
				}
				if err := row.Scan(&committed); err != nil {
					return 0, err
				}
				if committed > 0 {
					if transient {
						switched.Store(true)
						if mode == "postcommit-deadline" {
							return 0, context.DeadlineExceeded
						}
						return f.owner.base.head.Load() + 1, nil
					}
					if switched.CompareAndSwap(false, true) {
						var err error
						if mode == "grant" {
							_, err = fixtureOwner.ExecContext(ctx, `UPDATE catalog_acl SET expires=expires+1 WHERE action='support.route-diagnostic.request'`)
						} else {
							_, err = fixtureOwner.ExecContext(ctx, `UPDATE identity_sessions SET generation=generation+1 WHERE id=$1`, f.session)
						}
						if err != nil {
							return 0, err
						}
					}
				}
				return f.owner.base.head.Load(), nil
			})
			path, raw := contract.DeviceOfferPath, []byte("{}")
			if mode != "empty-generation" {
				path, raw = contract.DeviceResultPath, f.result(t)
			}
			// Count the retry audit even on HTTP failure. It distinguishes a
			// rejected transaction from a withheld postcommit response.
			check := func(stage string, started time.Time, reply *httptest.ResponseRecorder, first []byte) []byte {
				t.Helper()
				elapsed := time.Since(started).Milliseconds()
				var stored, receipt []byte
				var accepted, retried int
				var bound bool
				err := fixtureOwner.QueryRowContext(t.Context(), `SELECT r.result,r.receipt,a.accepted,a.retried,COALESCE(a.bound,false)
 FROM managed_support_route_diagnostic_commands c JOIN managed_support_route_diagnostic_results r ON r.command_id=c.id
 CROSS JOIN LATERAL (SELECT count(*) FILTER (WHERE action='support.route-diagnostic.result.accept') AS accepted,
   count(*) FILTER (WHERE action='support.route-diagnostic.result.accept.retry') AS retried,
   bool_and(actor=c.device AND outcome='allowed' AND before_hash=r.permit_hash AND after_hash=r.result_hash) AS bound
 FROM catalog_audit WHERE target=c.device AND request_id=c.request_id
   AND action IN ('support.route-diagnostic.result.accept','support.route-diagnostic.result.accept.retry')) a
 WHERE c.id=$1 AND c.device=$2`, f.command.CommandID, f.command.TargetDevice).Scan(&stored, &receipt, &accepted, &retried, &bound)
				status, retries := http.StatusServiceUnavailable, 0
				if first != nil {
					status, retries = http.StatusOK, 1
				}
				switch {
				case err != nil:
					stage += "_read"
				case !switched.Load():
					stage += "_fault_not_reached"
				case calls.Load() == 0:
					if reply.Header().Get("Date") == "" {
						stage += "_admission_or_clock"
					} else {
						stage += "_before_head"
					}
				case reply.Code != status:
					if first != nil && retried == 0 {
						stage += "_before_commit"
					} else {
						stage += "_after_commit"
					}
				case accepted != 1 || retried != retries || !bound:
					stage += "_audit"
				case !bytes.Equal(stored, raw) || len(receipt) == 0:
					stage += "_storage"
				case first != nil && (!bytes.Equal(first, receipt) || !bytes.Equal(first, reply.Body.Bytes())):
					stage += "_receipt"
				default:
					return receipt
				}
				t.Fatalf("stage=%s head_calls=%d elapsed_ms=%d accept=%d retry=%d head_context_expired=%t",
					stage, min(calls.Load(), 99), min(elapsed, 60000), min(accepted, 99), min(retried, 99), expired.Load())
				return nil
			}
			started := time.Now()
			reply := f.post(t, path, raw)
			var first []byte
			if transient {
				first = check("initial", started, reply, nil)
			} else if reply.Code != http.StatusServiceUnavailable || !switched.Load() {
				t.Fatal("postcommit authority change was not observed and withheld")
			}
			routeDeviceDenied(t, reply)
			if mode == "empty-generation" {
				f.counts(t, 0, 0)
			} else {
				f.counts(t, 1, 1)
			}
			if transient {
				f.head = observe(f.owner.base.epoch)
				calls.Store(0)
				expired.Store(false)
				started = time.Now()
				retry := f.post(t, path, raw)
				check("retry", started, retry, first)
				f.counts(t, 1, 1)
			}
		})
	}
}

func TestRouteDiagnosticDeviceRolesAndExplicitInstallRemainClosed(t *testing.T) {
	f := newRouteDeviceFixture(t, true)
	if err := f.api.InstallSupportRouteDiagnostic(t.Context(), f.head, f.owner.base.issuer.ConfigRoots); !errors.Is(err, enrollment.ErrDenied) {
		t.Fatal("duplicate install allowed", err)
	}
	for _, db := range []*sql.DB{fixtureOwner, fixtureControl, fixtureSigner, fixtureSourceWorker} {
		store, err := enrollment.NewStore(db, bytes.Repeat([]byte{83}, 32))
		if err != nil {
			t.Fatal(err)
		}
		api, err := enrollment.NewAPI(store, nil, f.api.Origin, f.api.Roots, false)
		if err != nil {
			t.Fatal(err)
		}
		if err = api.InstallSupportRouteDiagnostic(t.Context(), f.head, f.owner.base.issuer.ConfigRoots); !errors.Is(err, enrollment.ErrDenied) {
			t.Fatal("foreign role installed DEVICE", err)
		}
		if _, err = db.Exec(`SELECT managed_support_route_device_candidate($1,$2,$3,$4,$5,$6,$7,$8)`, append(f.args(f.current()), false)...); err == nil {
			t.Fatal("foreign role entered DEVICE")
		}
	}
	for _, query := range []string{`SELECT command FROM managed_support_route_diagnostic_commands`, `SELECT permit FROM managed_support_route_diagnostic_permits`,
		`SELECT result FROM managed_support_route_diagnostic_results`, `SELECT receipt FROM managed_support_route_diagnostic_proofs`,
		`SELECT nextval('managed_support_route_diagnostic_incarnation_sequence')`, `SELECT managed_support_route_control_authority('', '',7,1,1)`,
		`SELECT managed_support_route_device_session('','','','',1,7,1)`, `SELECT managed_support_route_device_audit('','','',1,'','')`} {
		if _, err := fixtureDevice.Exec(query); err == nil {
			t.Fatal("direct/private capability granted")
		}
	}
	var count int
	if err := fixtureOwner.QueryRow(`SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='public'
  AND p.proname LIKE 'managed_support_route_device_%' AND has_function_privilege('syn443_identity_api',p.oid,'EXECUTE')`).Scan(&count); err != nil || count != 4 {
		t.Fatal("DEVICE role scope", count, err)
	}
	for range 2 {
		for _, definition := range SupportRouteDiagnosticOwnerDefinitions() {
			if _, err := fixtureOwner.Exec(definition); err != nil {
				t.Fatal("owner replay", err)
			}
		}
	}
	f.offer(t)
	f.counts(t, 1, 0)
	disabled, err := enrollment.NewAPI(f.store, nil, f.api.Origin, f.api.Roots, false)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, f.api.Origin+contract.DeviceOfferPath, bytes.NewReader([]byte("{}")))
	reply := httptest.NewRecorder()
	disabled.ServeHTTP(reply, req)
	if reply.Code != 404 {
		t.Fatal("default startup activated DEVICE", reply.Code)
	}
}
