//go:build postgres

package deviceprovisioning

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/catalog"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
	"github.com/nd4y/syn443-control-plane/internal/supportdiagnostic/contract"
	"github.com/nd4y/syn443-control-plane/internal/supportdiagnosticstore"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusauthority"
)

type routeControlFixture struct {
	owner     *routeStorageFixture
	control   *ConfigurationControl
	api       *catalog.API
	backend   RouteDiagnosticOperatorBackend
	inspector *enrollment.RouteDiagnosticActivationVerifier
	v         *verifier
	key       *ecdsa.PrivateKey
	now       time.Time
}

type routeControlInspectionFunc func(context.Context, RouteDiagnosticActivationInspectionEvidence, time.Time) (contract.LiveBinding, error)

func (f routeControlInspectionFunc) InspectRouteDiagnosticActivation(ctx context.Context, e RouteDiagnosticActivationInspectionEvidence, at time.Time) (contract.LiveBinding, error) {
	return f(ctx, e, at)
}

func newRouteControlFixture(t *testing.T) *routeControlFixture {
	t.Helper()
	owner := newRouteStorageFixture(t)
	if _, err := fixtureOwner.Exec(RouteDiagnosticAdmissionSchema + "\n" + RouteDiagnosticControlSchema); err != nil {
		t.Fatal("explicit restricted route schema", err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	thumb, _ := identity.PublicJWK(&key.PublicKey).Thumbprint()
	f := &routeControlFixture{owner: owner, key: key, now: owner.now.Add(100 * time.Millisecond)}
	f.v = &verifier{p: identity.Principal{Issuer: "https://identity.example.invalid/realms/test", Subject: "synthetic-admin", Thumbprint: thumb, Expires: owner.now.Add(time.Hour).Unix(), AuthTime: owner.now.Unix(), ACR: "urn:syn443:loa:2", Methods: []string{"otp"}, Scope: "syn443.control"}}
	if identity.Hash([]byte(f.v.p.Issuer+"\x00"+f.v.p.Subject)) != owner.base.actor {
		t.Fatal("synthetic actor fixture drift")
	}
	store, err := enrollment.NewStore(fixtureControl, bytes.Repeat([]byte{91}, 32))
	if err != nil {
		t.Fatal(err)
	}
	f.control = &ConfigurationControl{Store: store, Verifier: f.v, Origin: "https://control.example.invalid", AssuranceACR: "urn:syn443:loa:2"}
	f.inspector, err = f.newActivationInspector(f.owner.base.issuer.PolicyRoots)
	if err != nil {
		t.Fatal("independent enrollment activation inspector", err)
	}
	f.setHead(t, owner.base.epoch)
	cat, err := catalog.NewStore(fixtureControl, bytes.Repeat([]byte{91}, 32))
	if err != nil {
		t.Fatal(err)
	}
	f.api, err = catalog.NewAPI(cat, f.v, f.control.Origin, f.control.AssuranceACR, false)
	if err != nil {
		t.Fatal(err)
	}
	f.api.Configurations = f.control.ControlAction
	f.api.Clock = func() time.Time { return f.now }
	return f
}
func (f *routeControlFixture) setHead(t *testing.T, head supportstatusauthority.EpochHead) {
	t.Helper()
	var err error
	f.backend, err = NewRouteDiagnosticOperator(f.control.Store, head, f.inspector, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	f.control.SupportRouteDiagnostic = f.backend
}

func (f *routeControlFixture) newActivationInspector(roots map[string]*ecdsa.PublicKey) (*enrollment.RouteDiagnosticActivationVerifier, error) {
	return enrollment.NewRouteDiagnosticActivationVerifier(f.readActivation,
		func(ctx context.Context, ref enrollment.RouteDiagnosticPublicationRef, ciphertext []byte) ([]byte, error) {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return f.owner.opener.Open(ciphertext, "publication/v1/"+ref.TargetDevice+"/"+strconv.FormatInt(ref.Revision, 10))
		}, roots)
}
func (f *routeControlFixture) operation() string {
	return identity.Hash([]byte("synthetic route Control operation"))
}
func (f *routeControlFixture) receipt(t *testing.T, operation string, request contract.Request) invitation.Receipt {
	t.Helper()
	raw := routeStoreWire(invitation.Envelope{Version: 1, Action: contract.RequestGrant, RequestID: operation, Payload: routeStoreWire(request)})
	return invitation.Receipt{Token: token, Proof: signed(t, f.key, f.control.Origin+"/v1/control/action", token, "", raw, f.now), URI: f.control.Origin + "/v1/control/action", Body: raw, AcceptedAt: f.now.Unix()}
}
func (f *routeControlFixture) callReceipt(r invitation.Receipt) *httptest.ResponseRecorder {
	request := httptest.NewRequest(http.MethodPost, r.URI, bytes.NewReader(r.Body))
	request.RemoteAddr = "127.0.0.1:49002"
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "DPoP "+r.Token)
	request.Header.Set("DPoP", r.Proof)
	reply := httptest.NewRecorder()
	f.api.ServeHTTP(reply, request)
	return reply
}
func (f *routeControlFixture) call(t *testing.T, operation string, request contract.Request) *httptest.ResponseRecorder {
	return f.callReceipt(f.receipt(t, operation, request))
}
func routeControlView(t *testing.T, reply *httptest.ResponseRecorder) RouteDiagnosticOperatorView {
	t.Helper()
	var v RouteDiagnosticOperatorView
	var fields map[string]json.RawMessage
	if reply.Code != http.StatusOK || identity.DecodeConfiguration(reply.Body.Bytes(), &v) != nil || json.Unmarshal(reply.Body.Bytes(), &fields) != nil || len(fields) != 7 || v.untilMs != 0 || v.Action != contract.Action {
		t.Fatal("closed route Control response", reply.Code)
	}
	return v
}

type routeControlSnapshot struct {
	command, input, receipt []byte
	bodyHash, receiptHash   string
	accepted, until         int64
	count, audits           int
}

func (f *routeControlFixture) snapshot(t *testing.T) routeControlSnapshot {
	t.Helper()
	var s routeControlSnapshot
	if err := fixtureOwner.QueryRow(`SELECT count(*) FROM managed_support_route_diagnostic_commands`).Scan(&s.count); err != nil {
		t.Fatal(err)
	}
	if err := fixtureOwner.QueryRow(`SELECT count(*) FROM catalog_audit WHERE action LIKE 'support.route-diagnostic.%'`).Scan(&s.audits); err != nil {
		t.Fatal(err)
	}
	if s.count == 0 {
		return s
	}
	if err := fixtureOwner.QueryRow(`SELECT c.command,c.input,p.receipt,a.body_hash,a.receipt_hash,a.admitted_at_ms,a.admission_until_ms FROM managed_support_route_diagnostic_commands c
 JOIN managed_support_route_diagnostic_admissions a ON a.command_id=c.id LEFT JOIN managed_support_route_diagnostic_proofs p ON p.command_id=c.id WHERE c.id=$1`, routeDiagnosticCommandID(f.owner.base.actor, f.operation())).
		Scan(&s.command, &s.input, &s.receipt, &s.bodyHash, &s.receiptHash, &s.accepted, &s.until); err != nil {
		t.Fatal(err)
	}
	return s
}
func sameRouteAdmission(a, b routeControlSnapshot) bool {
	return bytes.Equal(a.command, b.command) && bytes.Equal(a.input, b.input) && bytes.Equal(a.receipt, b.receipt) && a.bodyHash == b.bodyHash && a.receiptHash == b.receiptHash && a.accepted == b.accepted && a.until == b.until && a.count == b.count
}
func (f *routeControlFixture) input(t *testing.T) (RouteDiagnosticOperatorScope, []byte) {
	t.Helper()
	receipt := f.receipt(t, f.operation(), f.owner.request)
	scope, err := verifyRouteDiagnosticOperator(t.Context(), f.v, receipt, f.control.Origin, f.control.AssuranceACR, f.now)
	if err != nil {
		t.Fatal(err)
	}
	scope.SecurityEpoch = f.owner.base.head.Load()
	scope.ObservedAtMs = f.now.UnixMilli()
	raw, _ := json.Marshal(receipt)
	return scope, f.control.Store.Seal(raw, routeDiagnosticAdmissionAAD(scope.CommandID))
}

func TestRouteDiagnosticControlPersistsAuthenticatedFirstProof(t *testing.T) {
	f := newRouteControlFixture(t)
	// The real enrollment owner key83 cannot decrypt CONTROL/CONFIG key91
	// receipts. Positive admission therefore needs the independent inspector.
	probe := f.control.Store.Seal([]byte("synthetic layer-only receipt"), "synthetic split-key purpose")
	defer clear(probe)
	opened, openErr := f.owner.opener.Open(probe, "synthetic split-key purpose")
	defer clear(opened)
	if openErr == nil {
		t.Fatal("fixture accidentally shared layer and enrollment keys")
	}
	original := f.receipt(t, f.operation(), f.owner.request)
	view := routeControlView(t, f.callReceipt(original))
	stored := f.snapshot(t)
	if stored.count != 1 || stored.audits != 1 || stored.bodyHash != identity.Hash(original.Body) || stored.receiptHash != identity.Hash(stored.receipt) || stored.until > stored.accepted+180000 || stored.until <= view.RequestedAtMs || view.ExpiresAtMs-view.RequestedAtMs != 300000 {
		t.Fatal("first admission lifetime/lineage")
	}
	raw, err := f.control.Store.Open(stored.receipt, routeDiagnosticAdmissionAAD(view.CommandID))
	if err != nil {
		t.Fatal(err)
	}
	defer clear(raw)
	var reopened invitation.Receipt
	if identity.DecodeConfiguration(raw, &reopened) != nil || !bytes.Equal(reopened.Body, original.Body) || reopened.Proof != original.Proof || reopened.Token != original.Token {
		t.Fatal("original protected proof changed")
	}
	scope, err := verifyRouteDiagnosticOperator(t.Context(), f.v, reopened, f.control.Origin, f.control.AssuranceACR, time.UnixMilli(view.RequestedAtMs))
	if err != nil || scope.CommandID != view.CommandID || scope.PayloadHash != identity.Hash(stored.input) {
		t.Fatal("independently reopenable original", err)
	}
	command, err := contract.DecodeCommand(stored.command)
	if err != nil || command.RouteRef != f.owner.request.RouteRef {
		t.Fatal("assigned reference changed", err)
	}
	var cutoff int64
	if err = fixtureOwner.QueryRow(`SELECT admission_until_ms FROM managed_support_route_diagnostic_commands WHERE id=$1`, view.CommandID).Scan(&cutoff); err != nil || cutoff != stored.until {
		t.Fatal("owner cutoff not bound", err)
	}
}

func TestRouteDiagnosticControlClockCoversDelayBeforeSQLInvocation(t *testing.T) {
	t.Run("first-row-is-not-future-after-dispatch-delay", func(t *testing.T) {
		f := newRouteControlFixture(t)
		f.now = f.owner.now.Add(500 * time.Millisecond)
		// Simulate a delay before the first control dispatch only. The next
		// HTTP request still starts at the same allowed catalog second. A
		// 100ms gap could elapse inside the real race-enabled request, while
		// rolling the catalog clock back would exercise a different denial.
		dispatch := f.api.Configurations
		f.api.Configurations = func(ctx context.Context, token, proof string, body []byte, now time.Time) (any, error) {
			return dispatch(ctx, token, proof, body, now.Add(20*time.Second))
		}
		first := routeControlView(t, f.call(t, f.operation(), f.owner.request))
		f.api.Configurations = dispatch
		before := f.snapshot(t)
		scope, sealed := f.input(t)
		defer clear(sealed)
		tx, err := fixtureControl.BeginTx(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		// The first command is 150ms ahead of the caller's initial sample,
		// but already in the past when this transaction dispatches its fence.
		scope.ObservedAtMs = first.RequestedAtMs - 150
		if _, err = tx.ExecContext(t.Context(), `SELECT pg_sleep(0.35)`); err != nil {
			t.Fatal(err)
		}
		backend := f.backend.(*sqlRouteDiagnosticOperator)
		candidate, err := backend.candidate(t.Context(), tx, scope, time.UnixMilli(scope.ObservedAtMs), true)
		defer candidate.clear()
		if err != nil || !bytes.Equal(candidate.raw, before.command) || candidate.created != first.RequestedAtMs || candidate.admissionUntil != before.until {
			t.Fatal("pre-SQL elapsed time lost the first command", err)
		}
		// At the exact boundary, test the real candidate against a fixed
		// caller clock, independent of CI load and transaction elapsed time.
		issued := time.UnixMilli(first.RequestedAtMs)
		cmd, err := candidateCommand(candidate, scope, issued)
		if err != nil {
			t.Fatal("decode persisted command", err)
		}
		if _, err = backend.active(t.Context(), candidate, scope, cmd, func() time.Time { return issued.Add(-time.Millisecond) }); !errors.Is(err, enrollment.ErrDenied) {
			t.Fatal("accepted command one millisecond before issuance", err)
		}
		if _, err = backend.active(t.Context(), candidate, scope, cmd, func() time.Time { return issued }); err != nil {
			t.Fatal("command unavailable at issuance", err)
		}
		if err = backend.Revalidate(t.Context(), tx, scope, issued.Add(500*time.Millisecond)); err != nil {
			t.Fatal("same transaction lost its original anchor", err)
		}
		if err = tx.Rollback(); err != nil {
			t.Fatal(err)
		}
		if after := f.snapshot(t); !sameRouteAdmission(before, after) || after.audits != before.audits {
			t.Fatal("read fence changed first custody")
		}
		// SQL's conservative elapsed time never replaces the caller's live
		// publication/command clock or permits an actual future command.
		if first.RequestedAtMs-f.now.UnixMilli() < 20000 {
			t.Fatal("initial dispatch did not place the command beyond the HTTP request deadline")
		}
		if reply := f.call(t, f.operation(), f.owner.request); reply.Code != http.StatusForbidden {
			t.Fatal("genuinely future command became usable", reply.Code)
		}
		f.now = time.UnixMilli(first.RequestedAtMs).Add(750 * time.Millisecond)
		if retry := routeControlView(t, f.call(t, f.operation(), f.owner.request)); retry != first {
			t.Fatal("retry renewed immutable command metadata")
		}
		if after := f.snapshot(t); !sameRouteAdmission(before, after) || after.audits != before.audits+1 {
			t.Fatal("exact retry changed original proof or audit lineage")
		}
	})
	for _, mode := range []string{"minimum-authority-elapsed", "before-anchor", "future-sample", "minimum-command-ttl"} {
		t.Run(mode, func(t *testing.T) {
			f := newRouteControlFixture(t)
			f.owner.request.TTLSeconds = 60
			scope, sealed := f.input(t)
			defer clear(sealed)
			tx, err := fixtureControl.BeginTx(t.Context(), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			if mode == "minimum-authority-elapsed" {
				scope.ObservedAtMs = scope.PrincipalUntilMs - 60150
			}
			backend := f.backend.(*sqlRouteDiagnosticOperator)
			at := time.UnixMilli(scope.ObservedAtMs)
			candidate, err := backend.candidate(t.Context(), tx, scope, at, false)
			defer candidate.clear()
			if err != nil {
				t.Fatal("verified restricted candidate", err)
			}
			command, err := candidateCommand(candidate, scope, at)
			if err != nil {
				t.Fatal(err)
			}
			live, err := backend.active(t.Context(), candidate, scope, command, func() time.Time { return at })
			if err != nil {
				t.Fatal("verified active fixture policy", err)
			}
			requested := scope.ObservedAtMs
			switch mode {
			case "before-anchor":
				requested--
			case "future-sample":
				requested += 30000
			default:
				// Real elapsed time before the entry point, not an owner-written
				// forged command or a weakened expiry assertion.
				if _, err = tx.ExecContext(t.Context(), `SELECT pg_sleep(0.35)`); err != nil {
					t.Fatal(err)
				}
			}
			var raw []byte
			var state string
			var until int64
			err = tx.QueryRowContext(t.Context(), `SELECT command,state,response_until_ms FROM public.managed_support_route_control_admit($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)`,
				scope.Actor, scope.RequestID, scope.Device, routeDiagnosticInput(scope), scope.BodyHash, scope.AcceptedAtMs, scope.PrincipalUntilMs, scope.SecurityEpoch, scope.ObservedAtMs,
				sealed, candidate.activationHash, live.CheckCount, live.UntilMs, time.Hour.Milliseconds(), requested).Scan(&raw, &state, &until)
			defer clear(raw)
			if mode != "minimum-command-ttl" {
				if !errors.Is(supportStatusAdmissionError(err), enrollment.ErrDenied) {
					t.Fatal("late or unbound time was accepted", err)
				}
				if err = tx.Rollback(); err != nil {
					t.Fatal(err)
				}
				if after := f.snapshot(t); after.count != 0 || after.audits != 0 {
					t.Fatal("rejected dispatch retained custody")
				}
				return
			}
			if err != nil {
				t.Fatal("minimum command TTL rejected", err)
			}
			first, err := contract.DecodeCommand(raw)
			if err != nil || state != "requested" || first.RequestedAtMs != requested || first.ExpiresAtMs != requested+60000 || until != first.ExpiresAtMs {
				t.Fatal("minimum TTL or explicit first time was renewed", err)
			}
			if err = backend.Revalidate(t.Context(), tx, scope, at.Add(time.Second)); err != nil {
				t.Fatal("valid minimum TTL lost live authority", err)
			}
			if err = tx.Commit(); err != nil {
				t.Fatal(err)
			}
			if after := f.snapshot(t); after.count != 1 || after.audits != 1 || !bytes.Equal(after.command, raw) {
				t.Fatal("first command/audit did not commit atomically")
			}
		})
	}
}

func TestRouteDiagnosticControlRejectsProofMFAAndScopeSubstitution(t *testing.T) {
	for _, mode := range []string{"dpop-body", "dpop-key", "mfa", "principal-short", "grant-short", "scope", "exact-grant", "foreign-device", "disabled", "noncanonical", "future-floor"} {
		t.Run(mode, func(t *testing.T) {
			f := newRouteControlFixture(t)
			request := f.owner.request
			if mode == "foreign-device" {
				request.TargetDevice = "synthetic-other-device"
			}
			r := f.receipt(t, f.operation(), request)
			switch mode {
			case "dpop-body":
				r.Body = append([]byte(" "), r.Body...)
			case "dpop-key":
				r.Proof = signed(t, f.owner.base.configKey, r.URI, token, "", r.Body, f.now)
			case "mfa":
				f.v.p.Methods = nil
			case "principal-short":
				f.v.p.Expires = f.now.Add(59 * time.Second).Unix()
			case "grant-short":
				if _, err := fixtureOwner.Exec(`UPDATE catalog_acl SET expires=$1 WHERE action='support.route-diagnostic.request'`, f.now.Add(59*time.Second).Unix()); err != nil {
					t.Fatal(err)
				}
			case "scope":
				f.v.p.Scope = "syn443.device"
			case "exact-grant":
				if _, err := fixtureOwner.Exec(`DELETE FROM catalog_acl WHERE action='support.route-diagnostic.request'`); err != nil {
					t.Fatal(err)
				}
			case "disabled":
				f.control.SupportRouteDiagnostic = nil
			case "noncanonical":
				r.Body = append([]byte(" "), r.Body...)
				r.Proof = signed(t, f.key, r.URI, token, "", r.Body, f.now)
			case "future-floor":
				if _, err := fixtureOwner.Exec(`UPDATE catalog_clock SET second=$1 WHERE id=true`, f.now.Unix()+1); err != nil {
					t.Fatal(err)
				}
			}
			if reply := f.callReceipt(r); reply.Code == http.StatusOK {
				t.Fatal("denied route request admitted", mode)
			}
			if s := f.snapshot(t); s.count != 0 || s.audits != 0 {
				t.Fatal("denied operation mutated custody")
			}
		})
	}
}

func TestRouteDiagnosticControlRequiresCurrentSignedActivation(t *testing.T) {
	for _, mode := range []string{"missing", "corrupt", "revision", "profile", "hash", "foreign-root", "projection-zero", "projection-five", "projection-holder", "projection-route", "projection-until", "inspection-error"} {
		t.Run(mode, func(t *testing.T) {
			f := newRouteControlFixture(t)
			request := f.owner.request
			var err error
			switch mode {
			case "missing":
				_, err = fixtureOwner.Exec(`DELETE FROM identity_policy_activation WHERE device=$1`, request.TargetDevice)
			case "corrupt":
				_, err = fixtureOwner.Exec(`UPDATE identity_devices SET publication=set_byte(publication,octet_length(publication)-1,get_byte(publication,octet_length(publication)-1)#1) WHERE id=$1`, request.TargetDevice)
			case "revision":
				request.RouteRef.PolicyRevision++
			case "profile":
				request.RouteRef.ProfileRevision++
			case "hash":
				request.RouteRef.ContentHash = archiveDeviceStoreHash([]byte("synthetic other route content"))
			case "foreign-root":
				var inspector *enrollment.RouteDiagnosticActivationVerifier
				inspector, err = f.newActivationInspector(f.owner.base.issuer.ConfigRoots)
				if err == nil {
					f.backend, err = NewRouteDiagnosticOperator(f.control.Store, f.owner.base.epoch, inspector, time.Hour)
				}
				f.control.SupportRouteDiagnostic = f.backend
			case "projection-zero", "projection-five", "projection-holder", "projection-route", "projection-until", "inspection-error":
				inspector := routeControlInspectionFunc(func(ctx context.Context, e RouteDiagnosticActivationInspectionEvidence, at time.Time) (contract.LiveBinding, error) {
					live, err := f.inspector.InspectRouteDiagnosticActivation(ctx, e, at)
					if err != nil {
						return live, err
					}
					switch mode {
					case "projection-zero":
						live.CheckCount = 0
					case "projection-five":
						live.CheckCount = 5
					case "projection-holder":
						live.KeyThumbprint = identity.Hash([]byte("synthetic foreign projection"))
					case "projection-route":
						live.RouteRef.ProfileRevision++
					case "projection-until":
						live.UntilMs = e.Authority.UntilMs + 1
					case "inspection-error":
						return contract.LiveBinding{}, enrollment.ErrUnavailable
					}
					return live, nil
				})
				f.backend, err = NewRouteDiagnosticOperator(f.control.Store, f.owner.base.epoch, inspector, time.Hour)
				f.control.SupportRouteDiagnostic = f.backend
			}
			if err != nil {
				t.Fatal(err)
			}
			if reply := f.call(t, f.operation(), request); reply.Code != http.StatusForbidden {
				t.Fatal("unverified route accepted", mode, reply.Code)
			}
			if s := f.snapshot(t); s.count != 0 || s.audits != 0 {
				t.Fatal("unverified route stored")
			}
		})
	}
}

func TestRouteDiagnosticControlKeepsSameSecondRetryAndConflict(t *testing.T) {
	f := newRouteControlFixture(t)
	first := f.receipt(t, f.operation(), f.owner.request)
	view := routeControlView(t, f.callReceipt(first))
	before := f.snapshot(t)
	f.now = time.UnixMilli(view.RequestedAtMs).Add(200 * time.Millisecond)
	second := f.receipt(t, f.operation(), f.owner.request)
	if second.AcceptedAt != first.AcceptedAt || second.Proof == first.Proof || !bytes.Equal(first.Body, second.Body) {
		t.Fatal("retry fixture did not use fresh proof")
	}
	got := routeControlView(t, f.callReceipt(second))
	after := f.snapshot(t)
	if got != view || !sameRouteAdmission(before, after) || after.audits != before.audits+1 {
		t.Fatal("retry replaced first proof or lifetime")
	}
	request := f.owner.request
	request.TTLSeconds++
	if reply := f.call(t, f.operation(), request); reply.Code != http.StatusConflict {
		t.Fatal("same operation changed immutable request", reply.Code)
	}
	if s := f.snapshot(t); !sameRouteAdmission(after, s) || s.audits != after.audits {
		t.Fatal("conflict mutated first admission")
	}
	if reply := f.callReceipt(second); reply.Code != http.StatusForbidden {
		t.Fatal("exact DPoP replay accepted", reply.Code)
	}
}

func TestRouteDiagnosticControlRejectsWithdrawnOriginalAuthority(t *testing.T) {
	for _, mode := range []string{"regrant", "epoch", "floor", "inactive", "policy", "expiry"} {
		t.Run(mode, func(t *testing.T) {
			f := newRouteControlFixture(t)
			view := routeControlView(t, f.call(t, f.operation(), f.owner.request))
			before := f.snapshot(t)
			f.now = time.UnixMilli(view.RequestedAtMs).Add(time.Second)
			var err error
			switch mode {
			case "regrant":
				_, err = fixtureOwner.Exec(`DELETE FROM catalog_acl WHERE action='support.route-diagnostic.request'`)
				if err == nil {
					_, err = fixtureOwner.Exec(`INSERT INTO catalog_acl(actor,action,target_kind,target_id,expires) VALUES($1,'support.route-diagnostic.request','device',$2,$3)`, f.owner.base.actor, f.owner.request.TargetDevice, f.now.Add(time.Hour).Unix())
				}
			case "epoch":
				f.owner.base.head.Add(1)
			case "floor":
				_, err = fixtureOwner.Exec(`UPDATE managed_support_status_device_floors SET floor=floor+1 WHERE device=$1`, f.owner.request.TargetDevice)
			case "inactive":
				_, err = fixtureOwner.Exec(`UPDATE identity_devices SET active=false WHERE id=$1`, f.owner.request.TargetDevice)
			case "policy":
				_, err = fixtureOwner.Exec(`UPDATE identity_devices SET revision=revision+1 WHERE id=$1`, f.owner.request.TargetDevice)
			case "expiry":
				f.now = time.UnixMilli(before.until)
			}
			if err != nil {
				t.Fatal(err)
			}
			if reply := f.call(t, f.operation(), f.owner.request); reply.Code != http.StatusForbidden {
				t.Fatal("withdrawn original replayed", mode, reply.Code)
			}
			if after := f.snapshot(t); !sameRouteAdmission(before, after) || after.audits != before.audits {
				t.Fatal("withdrawn admission adopted or extended")
			}
		})
	}
}

func TestRouteDiagnosticControlSerializesOneUsableDeviceSlot(t *testing.T) {
	t.Run("minimum-command-ttl-keeps-the-real-first-deadline", func(t *testing.T) {
		f := newRouteControlFixture(t)
		f.owner.request.TTLSeconds = 60
		view := routeControlView(t, f.call(t, f.operation(), f.owner.request))
		stored := f.snapshot(t)
		if view.ExpiresAtMs-view.RequestedAtMs != 60000 || stored.until != view.ExpiresAtMs {
			t.Fatal("minimum command lifetime was renewed or shortened at admission")
		}
	})
	t.Run("expired-original-does-not-renew", func(t *testing.T) {
		f := newRouteControlFixture(t)
		first := routeControlView(t, f.call(t, f.operation(), f.owner.request))
		before := f.snapshot(t)
		f.now = time.UnixMilli(first.RequestedAtMs).Add(200 * time.Millisecond)
		other := identity.Hash([]byte("synthetic second route request"))
		if reply := f.call(t, other, f.owner.request); reply.Code != http.StatusConflict {
			t.Fatal("device slot not bounded", reply.Code)
		}
		routeControlView(t, f.call(t, f.operation(), f.owner.request))
		f.now = time.UnixMilli(before.until)
		f.v.p.AuthTime = f.now.Unix()
		if reply := f.call(t, f.operation(), f.owner.request); reply.Code != http.StatusForbidden {
			t.Fatal("original admission renewed", reply.Code)
		}
		got := routeControlView(t, f.call(t, other, f.owner.request))
		if got.CommandID == first.CommandID || got.RequestedAtMs < before.until {
			t.Fatal("new lifecycle did not preserve expired original")
		}
		var command, proof []byte
		var until int64
		if err := fixtureOwner.QueryRow(`SELECT c.command,p.receipt,c.admission_until_ms FROM managed_support_route_diagnostic_commands c JOIN managed_support_route_diagnostic_proofs p ON p.command_id=c.id WHERE c.id=$1`, first.CommandID).Scan(&command, &proof, &until); err != nil || !bytes.Equal(command, before.command) || !bytes.Equal(proof, before.receipt) || until != before.until {
			t.Fatal("first expired custody changed", err)
		}
	})
	t.Run("owner-and-restricted-Control-use-the-same-lock", func(t *testing.T) {
		f := newRouteControlFixture(t)
		request := f.receipt(t, f.operation(), f.owner.request)
		holder, err := fixtureOwner.BeginTx(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer holder.Rollback()
		if _, err = holder.Exec(`SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "support-route-diagnostic/device/"+f.owner.request.TargetDevice); err != nil {
			t.Fatal(err)
		}
		ownerDone := make(chan error, 1)
		controlDone := make(chan *httptest.ResponseRecorder, 1)
		go func() {
			_, e := f.owner.store.Create(t.Context(), f.owner.base.actor, "route-request-0001", routeStoreWire(f.owner.request), f.owner.command, f.now)
			ownerDone <- e
		}()
		go func() { controlDone <- f.callReceipt(request) }()
		deadline := time.Now().Add(2 * time.Second)
		for {
			var waiting int
			if err = fixtureOwner.QueryRow(`SELECT count(*) FROM pg_locks WHERE locktype='advisory' AND NOT granted`).Scan(&waiting); err != nil {
				t.Fatal(err)
			}
			if waiting >= 2 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("both admissions did not reach shared device lock")
			}
			time.Sleep(time.Millisecond)
		}
		if err = holder.Commit(); err != nil {
			t.Fatal(err)
		}
		ownerErr, reply := <-ownerDone, <-controlDone
		if !(ownerErr == nil && reply.Code == http.StatusConflict || errors.Is(ownerErr, supportdiagnosticstore.ErrConflict) && reply.Code == http.StatusOK) {
			t.Fatal("concurrent callers escaped one slot", ownerErr, reply.Code)
		}
		var count int
		if err = fixtureOwner.QueryRow(`SELECT count(*) FROM managed_support_route_diagnostic_commands`).Scan(&count); err != nil || count != 1 {
			t.Fatal("pending cardinality", count, err)
		}
	})
}

func TestRouteDiagnosticControlRollsBackAuditAndCallerTransactions(t *testing.T) {
	t.Run("caller-rollback", func(t *testing.T) {
		f := newRouteControlFixture(t)
		scope, sealed := f.input(t)
		defer clear(sealed)
		tx, err := fixtureControl.BeginTx(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		view, err := f.backend.Request(t.Context(), tx, scope, sealed)
		if err != nil || view.untilMs <= scope.ObservedAtMs {
			t.Fatal("actual restricted transaction", err)
		}
		if err = f.backend.Revalidate(t.Context(), tx, scope, time.UnixMilli(view.RequestedAtMs).Add(time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		if s := f.snapshot(t); s.count != 0 || s.audits != 0 {
			t.Fatal("uncommitted custody leaked to owner connection")
		}
		if err = tx.Rollback(); err != nil {
			t.Fatal(err)
		}
		if s := f.snapshot(t); s.count != 0 || s.audits != 0 {
			t.Fatal("caller rollback retained custody")
		}
	})
	for _, mode := range []string{"drop", "rewrite", "deferred"} {
		t.Run(mode, func(t *testing.T) {
			f := newRouteControlFixture(t)
			body := `IF NEW.action='support.route-diagnostic.request' THEN RETURN NULL; END IF; RETURN NEW;`
			if mode == "rewrite" {
				body = `IF NEW.action='support.route-diagnostic.request' THEN NEW.after_hash=''; END IF; RETURN NEW;`
			}
			if mode == "deferred" {
				body = `IF NEW.action='support.route-diagnostic.request' THEN RAISE EXCEPTION 'synthetic route commit failure'; END IF; RETURN NEW;`
			}
			if _, err := fixtureOwner.Exec(`CREATE FUNCTION route_control_fixture_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN ` + body + ` END $$`); err != nil {
				t.Fatal(err)
			}
			trigger := `CREATE TRIGGER route_control_fixture_audit BEFORE INSERT ON catalog_audit FOR EACH ROW EXECUTE FUNCTION route_control_fixture_audit()`
			if mode == "deferred" {
				trigger = `CREATE CONSTRAINT TRIGGER route_control_fixture_audit AFTER INSERT ON catalog_audit DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION route_control_fixture_audit()`
			}
			if _, err := fixtureOwner.Exec(trigger); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if _, err := fixtureOwner.Exec(`DROP TRIGGER IF EXISTS route_control_fixture_audit ON catalog_audit; DROP FUNCTION IF EXISTS route_control_fixture_audit()`); err != nil {
					t.Error(err)
				}
			})
			if reply := f.call(t, f.operation(), f.owner.request); reply.Code != http.StatusServiceUnavailable {
				t.Fatal("audit failure was not opaque", reply.Code)
			}
			if s := f.snapshot(t); s.count != 0 || s.audits != 0 {
				t.Fatal("audit rollback retained custody")
			}
			var sidecars int
			if err := fixtureOwner.QueryRow(`SELECT (SELECT count(*) FROM managed_support_route_diagnostic_admissions)+(SELECT count(*) FROM managed_support_route_diagnostic_proofs)`).Scan(&sidecars); err != nil || sidecars != 0 {
				t.Fatal("orphaned admission", sidecars, err)
			}
		})
	}
}

func TestRouteDiagnosticControlEnforcesRolesAndPostCommitFences(t *testing.T) {
	t.Run("exact-role-no-raw-custody", func(t *testing.T) {
		f := newRouteControlFixture(t)
		// A repeatable owner upgrade removes the superseded callable overload
		// in the same transaction as installing the three fixed entries.
		upgrade, err := fixtureOwner.BeginTx(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer upgrade.Rollback()
		if _, err = upgrade.Exec(`CREATE FUNCTION public.managed_support_route_control_admit(text,text,text,bytea,text,bigint,bigint,bigint,bigint,bytea,text,integer,bigint,bigint)
 RETURNS boolean LANGUAGE sql AS $$ SELECT true $$;
 GRANT EXECUTE ON FUNCTION public.managed_support_route_control_admit(text,text,text,bytea,text,bigint,bigint,bigint,bigint,bytea,text,integer,bigint,bigint),
 public.managed_support_route_control_candidate(text,text,text,bytea,text,bigint,bigint,bigint,bigint),
 public.managed_support_route_control_fence(text,text,text,bytea,text,bigint,bigint,bigint,bigint) TO syn443_control_api`); err != nil {
			t.Fatal("synthetic earlier entry", err)
		}
		for range 2 {
			if _, err = upgrade.Exec(RouteDiagnosticControlSchema); err != nil {
				t.Fatal("repeatable fixed entry migration", err)
			}
		}
		var obsolete bool
		if err = upgrade.QueryRow(`SELECT to_regprocedure('public.managed_support_route_control_admit(text,text,text,bytea,text,bigint,bigint,bigint,bigint,bytea,text,integer,bigint,bigint)') IS NOT NULL`).Scan(&obsolete); err != nil || obsolete {
			t.Fatal("earlier overload remained callable", err)
		}
		if err = upgrade.QueryRow(`SELECT has_function_privilege('syn443_control_api','public.managed_support_route_control_candidate(text,text,text,bytea,text,bigint,bigint,bigint,bigint)','EXECUTE')
 OR has_function_privilege('syn443_control_api','public.managed_support_route_control_fence(text,text,text,bytea,text,bigint,bigint,bigint,bigint)','EXECUTE')`).Scan(&obsolete); err != nil || obsolete {
			t.Fatal("raw publication wrapper executable after owner reinstall", err)
		}
		if err = upgrade.Commit(); err != nil {
			t.Fatal(err)
		}
		scope, sealed := f.input(t)
		defer clear(sealed)
		for _, db := range []*sql.DB{fixtureOwner, fixtureDevice, fixtureSigner, fixtureSourceWorker} {
			tx, err := db.BeginTx(t.Context(), nil)
			if err != nil {
				t.Fatal(err)
			}
			_, err = f.backend.Request(t.Context(), tx, scope, sealed)
			_ = tx.Rollback()
			if !errors.Is(err, enrollment.ErrDenied) {
				t.Fatal("foreign backend role", err)
			}
			if _, err = db.Exec(`SELECT * FROM managed_support_route_control_candidate_projection($1,$2,$3,$4,$5,$6,$7,$8,$9)`, scope.Actor, scope.RequestID, scope.Device, routeDiagnosticInput(scope), scope.BodyHash, scope.AcceptedAtMs, scope.PrincipalUntilMs, scope.SecurityEpoch, scope.ObservedAtMs); err == nil {
				t.Fatal("foreign SQL role")
			}
		}
		for _, name := range []string{"candidate", "fence"} {
			if _, err = fixtureControl.Exec(`SELECT * FROM public.managed_support_route_control_`+name+`($1,$2,$3,$4,$5,$6,$7,$8,$9)`, scope.Actor, scope.RequestID, scope.Device, routeDiagnosticInput(scope), scope.BodyHash, scope.AcceptedAtMs, scope.PrincipalUntilMs, scope.SecurityEpoch, scope.ObservedAtMs); err == nil {
				t.Fatal("CONTROL read a raw publication wrapper")
			}
		}
		rows, err := fixtureControl.QueryContext(t.Context(), `SELECT * FROM public.managed_support_route_control_candidate_projection($1,$2,$3,$4,$5,$6,$7,$8,$9)`, scope.Actor, scope.RequestID, scope.Device, routeDiagnosticInput(scope), scope.BodyHash, scope.AcceptedAtMs, scope.PrincipalUntilMs, scope.SecurityEpoch, scope.ObservedAtMs)
		if err != nil {
			t.Fatal("CONTROL projection unavailable", err)
		}
		columns, columnErr := rows.Columns()
		hasRow := rows.Next()
		rowErr := rows.Err()
		_ = rows.Close()
		if columnErr != nil || rowErr != nil || !hasRow || len(columns) != 16 {
			t.Fatal("unbounded CONTROL projection columns", columnErr)
		}
		for _, column := range columns {
			if column == "publication" {
				t.Fatal("CONTROL projection exposed ciphertext")
			}
		}
		for _, table := range []string{"commands", "approvals", "permits", "deliveries", "results", "incarnations", "admissions", "proofs"} {
			if _, err := fixtureControl.Exec(`SELECT * FROM public.managed_support_route_diagnostic_` + table); err == nil {
				t.Fatal("direct runtime custody read", table)
			}
		}
		var count int
		if err := fixtureOwner.QueryRow(`SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='public' AND p.proname LIKE 'managed_support_route_control_%' AND has_function_privilege('syn443_control_api',p.oid,'EXECUTE')`).Scan(&count); err != nil || count != 3 {
			t.Fatal("fixed entry allowlist", count, err)
		}
		for _, mode := range []string{"payload", "body", "purpose", "ciphertext", "epoch"} {
			changed, raw := scope, bytes.Clone(sealed)
			switch mode {
			case "payload":
				changed.PayloadHash = identity.Hash([]byte("synthetic foreign payload"))
			case "body":
				changed.BodyHash = identity.Hash([]byte("synthetic foreign body"))
			case "purpose":
				raw = f.control.Store.Seal([]byte("{}"), "synthetic-wrong-purpose")
			case "ciphertext":
				raw[len(raw)-1] ^= 1
			case "epoch":
				changed.SecurityEpoch++
			}
			tx, err := fixtureControl.BeginTx(t.Context(), nil)
			if err != nil {
				t.Fatal(err)
			}
			_, err = f.backend.Request(t.Context(), tx, changed, raw)
			_ = tx.Rollback()
			clear(raw)
			if !errors.Is(err, enrollment.ErrDenied) {
				t.Fatal("unbound scoped input", mode, err)
			}
		}
	})
	for _, mode := range []string{"epoch", "regrant", "unavailable-once", "deadline"} {
		t.Run("after-durable-commit/"+mode, func(t *testing.T) {
			f := newRouteControlFixture(t)
			epoch := f.owner.base.head.Load()
			var changed atomic.Bool
			var late atomic.Int64
			head := func(ctx context.Context) (int64, error) {
				var exists bool
				var until int64
				if err := fixtureOwner.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM managed_support_route_diagnostic_commands WHERE id=$1),COALESCE((SELECT admission_until_ms FROM managed_support_route_diagnostic_commands WHERE id=$1),0)`, routeDiagnosticCommandID(f.owner.base.actor, f.operation())).Scan(&exists, &until); err != nil {
					return 0, err
				}
				if exists && changed.CompareAndSwap(false, true) {
					switch mode {
					case "epoch":
						f.owner.base.head.Add(1)
					case "regrant":
						if _, err := fixtureOwner.ExecContext(ctx, `DELETE FROM catalog_acl WHERE actor=$1 AND action='support.route-diagnostic.request' AND target_id=$2`, f.owner.base.actor, f.owner.request.TargetDevice); err != nil {
							return 0, err
						}
						if _, err := fixtureOwner.ExecContext(ctx, `INSERT INTO catalog_acl(actor,action,target_kind,target_id,expires) VALUES($1,'support.route-diagnostic.request','device',$2,$3)`, f.owner.base.actor, f.owner.request.TargetDevice, f.now.Add(time.Hour).Unix()); err != nil {
							return 0, err
						}
					case "unavailable-once":
						return 0, errors.New("synthetic postcommit epoch unavailable")
					case "deadline":
						late.Store(until)
					}
				}
				if mode == "epoch" && changed.Load() {
					return epoch + 1, nil
				}
				return epoch, nil
			}
			f.setHead(t, head)
			if mode == "deadline" {
				// The real transaction/audit commits before the trusted advancing
				// clock crosses the first cutoff. No slow timer or SQL bypass.
				started := time.Now()
				current := func() time.Time {
					if at := late.Load(); at > 0 {
						return time.UnixMilli(at)
					}
					return f.now.Add(time.Since(started))
				}
				value, err := f.control.requestRouteDiagnostic(t.Context(), f.receipt(t, f.operation(), f.owner.request), current)
				if !errors.Is(err, enrollment.ErrUnavailable) || value != nil {
					t.Fatal("late durable response exposed", err)
				}
			} else {
				reply := f.call(t, f.operation(), f.owner.request)
				if reply.Code != http.StatusServiceUnavailable || bytes.Contains(reply.Body.Bytes(), []byte(routeDiagnosticCommandID(f.owner.base.actor, f.operation()))) {
					t.Fatal("late durable response exposed", reply.Code)
				}
			}
			before := f.snapshot(t)
			if before.count != 1 || before.audits != 1 || !changed.Load() {
				t.Fatal("fence did not observe actual durable commit")
			}
			if mode == "unavailable-once" {
				command, err := contract.DecodeCommand(before.command)
				if err != nil {
					t.Fatal(err)
				}
				f.now = time.UnixMilli(command.RequestedAtMs).Add(200 * time.Millisecond)
				routeControlView(t, f.call(t, f.operation(), f.owner.request))
				after := f.snapshot(t)
				if !sameRouteAdmission(before, after) || after.audits != 2 {
					t.Fatal("lost reply retry adopted proof")
				}
			}
		})
	}
}
