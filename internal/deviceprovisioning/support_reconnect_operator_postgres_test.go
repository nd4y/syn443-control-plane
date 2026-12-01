//go:build postgres

package deviceprovisioning

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusstore"
)

type reconnectOperatorTestBackend struct {
	control       *ConfigurationControl
	calls         []ReconnectOperatorScope
	originals     []invitation.Receipt
	first         ReconnectOperatorMetadata
	adjustView    func(ReconnectOperatorMetadata) ReconnectOperatorMetadata
	fence         func(context.Context, *sql.Tx, ReconnectOperatorScope, time.Time) error
	recordEffect  bool
	revalidations int
}

func (b *reconnectOperatorTestBackend) Request(ctx context.Context, tx *sql.Tx, scope ReconnectOperatorScope,
	sealed []byte) (ReconnectOperatorMetadata, error) {
	b.calls = append(b.calls, scope)
	raw, err := b.control.Store.Open(sealed, supportReconnectAdmissionAAD(scope.CommandID))
	if err != nil {
		return ReconnectOperatorMetadata{}, err
	}
	defer clear(raw)
	if wrong, err := b.control.Store.Open(sealed, supportStatusAdmissionAAD(scope.CommandID)); err == nil {
		clear(wrong)
		return ReconnectOperatorMetadata{}, errors.New("synthetic cross-purpose sealing failure")
	}
	var original invitation.Receipt
	if err = identity.DecodeConfiguration(raw, &original); err != nil {
		return ReconnectOperatorMetadata{}, err
	}
	if len(b.originals) > 0 && !bytes.Equal(b.originals[0].Body, original.Body) {
		return ReconnectOperatorMetadata{}, enrollment.ErrConflict
	}
	b.originals = append(b.originals, original)
	if b.recordEffect {
		if _, err = tx.ExecContext(ctx, `INSERT INTO public.catalog_audit(actor,action,target,request_id,observed_at,before_hash,after_hash,outcome)
		 VALUES($1,'synthetic-reconnect-effect',$2,$3,1,'','','fixture')`, scope.Actor, scope.TargetDevice, scope.RequestID); err != nil {
			return ReconnectOperatorMetadata{}, err
		}
	}
	if b.first.CommandID == "" {
		b.first = ReconnectOperatorMetadata{
			SchemaVersion: 1, Action: supportstatus.ReconnectAction, TargetDevice: scope.TargetDevice, CommandID: scope.CommandID,
			State: "requested", RequestedAtMs: scope.ObservedAtMs, ExpiresAtMs: scope.ObservedAtMs + int64(scope.TTLSeconds)*1000,
		}
	}
	if b.adjustView != nil {
		return b.adjustView(b.first), nil
	}
	return b.first, nil
}

func (b *reconnectOperatorTestBackend) RevalidateOriginal(ctx context.Context, tx *sql.Tx, scope ReconnectOperatorScope, at time.Time) error {
	b.revalidations++
	if b.fence != nil {
		return b.fence(ctx, tx, scope, at)
	}
	return nil
}

func reconnectOperatorTestRequest(f supportOperatorTestFixture) supportstatus.ReconnectRequest {
	return supportstatus.ReconnectRequest{SchemaVersion: 1, Action: supportstatus.ReconnectAction, TargetDevice: f.n.target.Device, TTLSeconds: 120}
}

func invokeRawReconnectOperator(t *testing.T, f supportOperatorTestFixture, raw []byte, token, proof string, expected int) []byte {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, f.control.Origin+"/v1/control/action", bytes.NewReader(raw))
	req.RemoteAddr = "127.0.0.1:8000"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "DPoP "+token)
	req.Header.Set("DPoP", proof)
	w := httptest.NewRecorder()
	f.api.ServeHTTP(w, req)
	if w.Code != expected {
		t.Fatalf("reconnect request returned HTTP %d, wanted %d", w.Code, expected)
	}
	return w.Body.Bytes()
}

func TestSupportReconnectOperatorRequiresExactDeviceFreshMFAAndClosedAction(t *testing.T) {
	f := newSupportOperatorTestFixture(t)
	request := reconnectOperatorTestRequest(f)
	until := f.n.f.now.Add(time.Hour)
	call := func(label string, body any, want int) []byte {
		t.Helper()
		response, _ := f.call(t, supportstatus.ReconnectRequestGrant, identity.Hash([]byte("synthetic "+label)), body, want)
		return response
	}
	f.control.SupportStatus = f.backend

	backend := &reconnectOperatorTestBackend{control: f.control}
	f.control.SupportReconnect = backend
	f.grant(t, supportstatus.RequestGrant, request.TargetDevice, until)
	call("status grant alone", request, http.StatusForbidden)
	f.grant(t, supportstatus.ReconnectRequestGrant, request.TargetDevice, until)
	f.control.SupportReconnect = nil
	call("disabled backend with current grant", request, http.StatusForbidden)
	f.control.SupportReconnect = backend
	foreign := request
	foreign.TargetDevice = "synthetic-reconnect-foreign"
	seedConfigurationDevice(t, storedLayersFixture{n: f.n}, foreign.TargetDevice, true)
	call("foreign target", foreign, http.StatusForbidden)
	f.call(t, supportstatus.ReconnectGetGrant, identity.Hash([]byte("synthetic unimplemented reconnect get")),
		f.address(request.TargetDevice, f.backend.command.CommandID), http.StatusBadRequest)
	call("open parameters", map[string]any{"schemaVersion": 1, "action": request.Action, "targetDevice": request.TargetDevice,
		"ttlSeconds": request.TTLSeconds, "desiredOn": true}, http.StatusBadRequest)
	expiredTTL := request
	expiredTTL.TTLSeconds = supportstatus.MaxTTLSeconds + 1
	call("unbounded ttl", expiredTTL, http.StatusBadRequest)
	wrongPurpose := request
	wrongPurpose.Action = supportstatus.Action
	call("status payload under reconnect grant", wrongPurpose, http.StatusBadRequest)

	f.n.f.v.p.ACR, f.n.f.v.p.Methods = "", nil
	first := call("stale assurance first id", request, http.StatusForbidden)
	second := call("stale assurance distinct id", request, http.StatusForbidden)
	unauthorized := call("stale assurance wrong device", foreign, http.StatusForbidden)
	if !bytes.Equal(first, second) || !bytes.Contains(first, []byte("catalog_reauthentication_required")) ||
		bytes.Contains(unauthorized, []byte("catalog_reauthentication_required")) || len(backend.calls) != 0 || len(f.backend.calls) != 0 {
		t.Fatal("open, stale or unrelated authority reached a backend or exposed command existence")
	}
}

func TestSupportReconnectOperatorSealsOriginalAndBindsDPoPExactRetry(t *testing.T) {
	f := newSupportOperatorTestFixture(t)
	request := reconnectOperatorTestRequest(f)
	f.grant(t, supportstatus.ReconnectRequestGrant, request.TargetDevice, f.n.f.now.Add(time.Hour))
	backend := &reconnectOperatorTestBackend{control: f.control}
	f.control.SupportReconnect = backend
	raw, token, proof := configurationCall(t, f.n, f.control, supportstatus.ReconnectRequestGrant, f.createID, request)
	changed := request
	changed.TTLSeconds++
	changedRaw, _, _ := configurationCall(t, f.n, f.control, supportstatus.ReconnectRequestGrant, f.createID, changed)
	invokeRawReconnectOperator(t, f, changedRaw, token, proof, http.StatusForbidden)
	first := invokeRawReconnectOperator(t, f, raw, token, proof, http.StatusOK)
	invokeRawReconnectOperator(t, f, raw, token, proof, http.StatusForbidden)
	retry, _ := f.call(t, supportstatus.ReconnectRequestGrant, f.createID, request, http.StatusOK)
	f.call(t, supportstatus.ReconnectRequestGrant, f.createID, changed, http.StatusConflict)
	if !bytes.Equal(first, retry) || len(backend.originals) != 2 || len(backend.calls) != 3 || backend.revalidations != 2 ||
		!bytes.Equal(backend.originals[0].Body, raw) || backend.originals[0].Proof == backend.originals[1].Proof {
		t.Fatal("replay or different body altered independently sealed admission")
	}
	var view ReconnectOperatorMetadata
	var fields map[string]json.RawMessage
	scoped := backend.calls[0]
	statusID, err := supportstatusstore.CommandID(f.n.actor.ID, f.createID)
	if err != nil || identity.Decode(first, &view, true) != nil || json.Unmarshal(first, &fields) != nil ||
		len(fields) != 7 || view != backend.first || view.Action != supportstatus.ReconnectAction || view.State != "requested" ||
		view.CommandID == statusID || scoped.Actor != f.n.actor.ID || scoped.RequestID != f.createID ||
		scoped.TargetDevice != request.TargetDevice || scoped.CommandID != view.CommandID || scoped.TTLSeconds != request.TTLSeconds ||
		scoped.AcceptedAtMs > scoped.ObservedAtMs || scoped.ObservedAtMs >= scoped.UntilMs {
		t.Fatal("wrong command domain, closed metadata, target or authenticated scope")
	}
	actor, envelope, until, err := verifyConfigurationReceipt(t.Context(), f.n.f.v, backend.originals[0],
		f.control.Origin, f.control.AssuranceACR, f.n.f.now)
	if err != nil || actor != scoped.Actor || envelope.Action != supportstatus.ReconnectRequestGrant ||
		envelope.RequestID != scoped.RequestID || identity.Hash(envelope.Payload) != scoped.PayloadHash || scoped.UntilMs > until*1000 {
		t.Fatal("original receipt does not independently verify under CONFIG", err)
	}
	var allowed, conflicts int
	if err = fixtureOwner.QueryRow(`SELECT count(*) FILTER (WHERE outcome='allowed' AND after_hash=$1),
	 count(*) FILTER (WHERE outcome='conflict' AND after_hash='') FROM public.catalog_audit
	 WHERE action=$2 AND actor=$3 AND target=$4 AND request_id=$5`,
		view.CommandID, supportstatus.ReconnectRequestGrant, scoped.Actor, scoped.TargetDevice, scoped.RequestID).
		Scan(&allowed, &conflicts); err != nil || allowed != 2 || conflicts != 1 {
		t.Fatal("request audit failed to preserve scoped closed outcomes", err)
	}
}

func TestSupportReconnectOperatorRevalidatesAfterAuditAndRollsBackScopeMismatch(t *testing.T) {
	for _, failure := range []string{"foreign-metadata", "late-authority"} {
		t.Run(failure, func(t *testing.T) {
			f := newSupportOperatorTestFixture(t)
			request := reconnectOperatorTestRequest(f)
			f.grant(t, supportstatus.ReconnectRequestGrant, request.TargetDevice, f.n.f.now.Add(time.Hour))
			backend := &reconnectOperatorTestBackend{control: f.control, recordEffect: true}
			f.control.SupportReconnect = backend
			wantRevalidation := 0
			if failure == "foreign-metadata" {
				backend.adjustView = func(view ReconnectOperatorMetadata) ReconnectOperatorMetadata {
					view.TargetDevice = "synthetic-reconnect-wrong-target"
					return view
				}
			} else {
				wantRevalidation = 1
				backend.fence = func(ctx context.Context, tx *sql.Tx, scope ReconnectOperatorScope, at time.Time) error {
					var matched int
					err := tx.QueryRowContext(ctx, `SELECT count(*) FROM public.catalog_audit
					 WHERE action=$1 AND outcome='allowed' AND request_id=$2 AND after_hash=$3`,
						supportstatus.ReconnectRequestGrant, scope.RequestID, scope.CommandID).Scan(&matched)
					if err != nil || matched != 1 || at.UnixMilli() < scope.ObservedAtMs {
						return errors.New("synthetic final authority check did not see its current transaction audit")
					}
					return enrollment.ErrDenied
				}
			}
			f.call(t, supportstatus.ReconnectRequestGrant, f.createID, request, http.StatusForbidden)
			var effects int
			if err := fixtureOwner.QueryRow(`SELECT count(*) FROM public.catalog_audit WHERE request_id=$1
			 AND (action='synthetic-reconnect-effect' OR (action=$2 AND outcome='allowed'))`,
				f.createID, supportstatus.ReconnectRequestGrant).Scan(&effects); err != nil ||
				effects != 0 || len(backend.calls) != 1 || backend.revalidations != wantRevalidation {
				t.Fatal("closed scope failure did not roll back effect and allowed audit", err)
			}
		})
	}
}
