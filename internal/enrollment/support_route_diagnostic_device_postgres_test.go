//go:build postgres

package enrollment

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/configuration"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/nd4y/syn443-control-plane/internal/routecheck"
	"github.com/nd4y/syn443-control-plane/internal/subscriptions"
	"github.com/nd4y/syn443-control-plane/internal/supportdiagnostic/contract"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
)

type fixtureAssignedRouteDeviceStore struct {
	record   *assignedRouteDeviceRecord
	raw      []byte
	receipt  contract.DeviceReceipt
	loads    int
	offered  int
	delivery bool
	fenced   bool
}

func (f *fixtureAssignedRouteDeviceStore) Load(_ context.Context, _ *sql.Tx, _ DeviceAuthority, id string, _ time.Time) (*assignedRouteDeviceRecord, error) {
	f.loads++
	if f.record != nil && id != "" && id != f.record.Offer.Command.CommandID {
		return nil, nil
	}
	return f.record, nil
}
func (f *fixtureAssignedRouteDeviceStore) RecordOffer(context.Context, *sql.Tx, DeviceAuthority, contract.Command, time.Time) error {
	f.offered++
	f.delivery = true
	return nil
}
func (f *fixtureAssignedRouteDeviceStore) AcceptResult(_ context.Context, _ *sql.Tx, _ DeviceAuthority, c contract.Command, raw []byte, at time.Time) (contract.DeviceReceipt, error) {
	if !f.delivery {
		return contract.DeviceReceipt{}, ErrDenied
	}
	if f.raw != nil {
		if !bytes.Equal(f.raw, raw) {
			return contract.DeviceReceipt{}, ErrConflict
		}
		return f.receipt, nil
	}
	hash, err := contract.CommandHash(c)
	if err != nil {
		return contract.DeviceReceipt{}, err
	}
	f.raw = bytes.Clone(raw)
	f.receipt = contract.DeviceReceipt{SchemaVersion: 1, Action: contract.Action, CommandID: c.CommandID, RequestHash: hash,
		ResultHash: identity.Hash(raw), AcceptedAtMs: at.UnixMilli()}
	return f.receipt, nil
}
func (f *fixtureAssignedRouteDeviceStore) RevalidateReply(context.Context, DeviceAuthority, contract.Command, string, int64, time.Time) error {
	if f.fenced {
		return ErrDenied
	}
	return nil
}

func TestAssignedRouteDeviceHTTPDefaultsClosedAndUsesExactDeviceProof(t *testing.T) {
	f := newFixture(t, 1)
	k := key(t)
	session, _, _ := f.register(t, k)
	body := []byte("{}")
	for _, path := range []string{contract.DeviceOfferPath, contract.DeviceResultPath} {
		expect(t, f.call(t, k, "POST", path, session.AccessToken, session.Nonce, body), http.StatusNotFound)
	}
	backend := &fixtureAssignedRouteDeviceStore{}
	f.api.assignedRouteDiagnostic = &assignedRouteDevice{backend: backend}
	proof := signed(t, k, "POST", f.origin+contract.DeviceOfferPath, session.AccessToken, session.Nonce, body, f.now)
	expect(t, statusDeviceRequest(f, contract.DeviceOfferPath, session.AccessToken, proof, []byte("{ }"), nil), http.StatusUnauthorized)
	expect(t, statusDeviceRequest(f, contract.DeviceOfferPath, session.AccessToken, proof, body,
		func(h http.Header) { h.Set("Origin", "") }), http.StatusBadRequest)
	expect(t, f.call(t, k, "POST", contract.DeviceOfferPath, session.AccessToken, session.Nonce, bytes.Repeat([]byte(" "), 1025)), http.StatusRequestEntityTooLarge)
	expect(t, f.call(t, k, "POST", contract.DeviceOfferPath, session.AccessToken, session.Nonce, []byte(`{"commandId":"unexpected"}`)), http.StatusBadRequest)
	expect(t, f.call(t, k, "POST", contract.DeviceResultPath, session.AccessToken, session.Nonce, body), http.StatusBadRequest)
	reply := statusDeviceRequest(f, contract.DeviceOfferPath, session.AccessToken, proof, body, nil)
	expect(t, reply, http.StatusNoContent)
	if reply.Body.Len() != 0 || reply.Header().Get("Cache-Control") != "no-store" || reply.Header().Get("Date") != f.now.Format(http.TimeFormat) {
		t.Fatal("unexpected empty offer receipt")
	}
	expect(t, statusDeviceRequest(f, contract.DeviceOfferPath, session.AccessToken, proof, body, nil), http.StatusUnauthorized)
	if backend.loads != 1 || backend.offered != 0 {
		t.Fatal("invalid request reached assigned route backend")
	}
}

func TestAssignedRouteDeviceHTTPRequiresActualActivationAndReceiptsFirstExactResult(t *testing.T) {
	f := newFixture(t, 1)
	// A later HTTP retry must observe the first transaction's accepted time.
	// Keep the deterministic epoch while advancing continuously across requests.
	started := time.Now()
	f.api.Clock = func() time.Time { return f.now.Add(time.Since(started)) }
	k := key(t)
	capabilities := []string{"engine-config.v1", "tun.lease.v1", "policy.keybound.v2", "route.health.v1", policy.RouteCheckPlanV2}
	session, _, _ := f.registerWithCapabilities(t, k, capabilities)
	if err := f.publisher().RunOnce(context.Background(), f.now); err != nil {
		t.Fatal("fixture publication failed")
	}
	profile := &routecheck.Profile{
		SchemaVersion: 2, ID: "fixture-diagnostics", Revision: 1, DeadlineMs: 9000,
		Leaves: []routecheck.Leaf{{ID: "connect", Check: routecheck.Check{Method: "tcp", Target: "health.example.invalid:443"}}},
		Gates:  []string{}, Stages: []routecheck.Expr{{Leaf: "connect"}},
	}
	activation := f.grant.Template.Activation
	network := configuration.NetworkPlan{SchemaVersion: 1, Activation: activation,
		Graph: configuration.Graph{Profiles: map[string]configuration.ProfileReference{}, Chains: map[string]configuration.Chain{},
			Balancers: map[string]configuration.Balancer{}, Final: "direct"},
		Network: configuration.NetworkSettings{SchemaVersion: 1, RequiredNetworks: []string{"tcp"}, DNSFinal: "system", DNSStrategy: "prefer_ipv4",
			RouteChecks: []configuration.OutboundCheckPlan{{Outbound: "direct", Required: true, Profile: profile}}},
	}
	engine, err := configuration.CompileNetworkPlan(context.Background(), network, func(configuration.ProfileReference) (subscriptions.Profile, error) {
		t.Fatal("fixture direct route unexpectedly resolved a profile")
		return subscriptions.Profile{}, configuration.ErrInvalid
	})
	if err != nil {
		t.Fatal("could not compile issued direct route fixture")
	}
	binding, err := f.store.Lookup(context.Background(), session.AccessToken, false)
	if err != nil {
		t.Fatal("missing scoped session")
	}
	base := f.call(t, k, "GET", "/v1/device/policy", session.AccessToken, session.Nonce, nil)
	expect(t, base, http.StatusOK)
	published, err := policy.VerifyBound(base.Body.String(), f.api.Roots, session.DeviceID, binding.Jkt, f.now)
	if err != nil {
		t.Fatal("real initial publication did not verify")
	}
	published.SecurityEpoch = 2
	published.RevocationFloor = 1
	published.RequiredCapabilities = capabilities
	published.ContentHash = engine.ContentHash
	published.EngineConfigB64 = base64.RawURLEncoding.EncodeToString(engine.EngineConfig)
	published.Activation = engine.Activation
	payload, err := json.Marshal(published)
	if err != nil {
		t.Fatal("cannot marshal fixture policy")
	}
	envelope, err := policy.Sign(payload, "fixture-root", f.key, session.DeviceID, published.Revision, f.now)
	if err != nil {
		t.Fatal("cannot sign fixture policy")
	}
	var grant string
	sealed := f.worker.Seal([]byte(envelope), "publication/v1/"+session.DeviceID+"/"+formatInt(published.Revision))
	if err := fixtureOwner.QueryRow(`UPDATE identity_devices SET publication=$2 WHERE id=$1 RETURNING publication_grant_hash`, session.DeviceID, sealed).Scan(&grant); err != nil {
		t.Fatal("cannot set exact signed fixture publication")
	}
	command := contract.Command{SchemaVersion: 1, Action: contract.Action, CommandID: random(), TargetDevice: session.DeviceID,
		KeyThumbprint: binding.Jkt, AuthorizationBinding: identity.Hash([]byte(binding.Jkt + "\x00" + grant)),
		SecurityEpoch: published.SecurityEpoch, RevocationFloor: published.RevocationFloor,
		RequestedAtMs: f.now.UnixMilli(), ExpiresAtMs: f.now.Add(time.Minute).UnixMilli(),
		RouteRef: contract.RouteReference{PolicyRevision: published.Revision, ContentHash: engine.ContentHash, OutboundTag: "direct",
			ProfileID: profile.ID, ProfileRevision: profile.Revision},
	}
	live := supportstatus.ReconnectBinding{TargetDevice: command.TargetDevice, KeyThumbprint: command.KeyThumbprint,
		AuthorizationBinding: command.AuthorizationBinding, SecurityEpoch: command.SecurityEpoch, RevocationFloor: command.RevocationFloor,
		UntilMs: published.OfflineUntilMs}
	operator := contract.OperatorBinding{RequesterHash: random(), GrantIncarnation: 1, UntilMs: command.ExpiresAtMs}
	configKey := key(t)
	configRoots := map[string]*ecdsa.PublicKey{"fixture-config": &configKey.PublicKey}
	approval, err := policy.IssueSupportRouteDiagnosticApproval(command, operator, "fixture-config", configKey, f.now)
	if err != nil {
		t.Fatal("cannot sign fixture approval")
	}
	permit, err := policy.IssueSupportRouteDiagnosticPermit(command, approval, configRoots,
		contract.LiveBinding{ReconnectBinding: live, RouteRef: command.RouteRef, CheckCount: 1}, operator, "fixture-root", f.key, f.now)
	if err != nil {
		t.Fatal("cannot sign fixture permit")
	}
	backend := &fixtureAssignedRouteDeviceStore{record: &assignedRouteDeviceRecord{Offer: contract.DeviceOffer{Command: command, Permit: permit},
		Approval: approval, Operator: operator, Binding: live}}
	f.api.assignedRouteDiagnostic = &assignedRouteDevice{backend: backend, configRoots: configRoots}
	post := func(path string, body []byte, status int) []byte {
		t.Helper()
		reply := f.call(t, k, "POST", path, session.AccessToken, session.Nonce, body)
		expect(t, reply, status)
		return bytes.Clone(reply.Body.Bytes())
	}
	post(contract.DeviceOfferPath, []byte("{}"), http.StatusForbidden)
	report := ActivationReport{Version: 1, PolicyRevision: published.Revision, EnvelopeHash: identity.Hash([]byte(envelope)),
		ActivationGeneration: 1, Outcome: "committed", ActivePolicyRevision: published.Revision}
	post(activationStatusPath, activationBody(t, report), http.StatusNoContent)
	wire := post(contract.DeviceOfferPath, []byte("{}"), http.StatusOK)
	offer, err := contract.DecodeDeviceOffer(wire)
	if err != nil || offer != backend.record.Offer || backend.offered != 1 {
		t.Fatal("wrong portable offer or admission before activation")
	}
	requestHash, err := contract.CommandHash(command)
	if err != nil {
		t.Fatal("cannot hash immutable command")
	}
	check := contract.CheckResult{Outcome: "TRUE", Code: "ok"}
	result := contract.Result{SchemaVersion: 1, Action: contract.Action, CommandID: command.CommandID, RequestHash: requestHash,
		PermitHash: identity.Hash([]byte(permit)), Outcome: "TRUE", Checks: []contract.CheckResult{check, check}}
	bad, err := json.Marshal(result)
	if err != nil {
		t.Fatal("cannot marshal closed result")
	}
	post(contract.DeviceResultPath, bad, http.StatusForbidden)
	if backend.raw != nil {
		t.Fatal("wrong profile count reached result storage")
	}
	result.Checks = result.Checks[:1]
	raw, err := json.Marshal(result)
	if err != nil {
		t.Fatal("cannot marshal scoped result")
	}
	first := post(contract.DeviceResultPath, raw, http.StatusOK)
	receipt, err := contract.DecodeDeviceReceipt(first)
	if err != nil || receipt.ResultHash != identity.Hash(raw) || !bytes.Equal(raw, backend.raw) {
		t.Fatal("receipt changed first raw accepted bytes")
	}
	if repeat := post(contract.DeviceResultPath, raw, http.StatusOK); !bytes.Equal(first, repeat) {
		t.Fatal("exact retry changed first receipt")
	}
	post(contract.DeviceResultPath, append([]byte{32}, raw...), http.StatusConflict)
	backend.fenced = true
	failure := post(contract.DeviceResultPath, raw, http.StatusServiceUnavailable)
	if bytes.Contains(failure, []byte(receipt.ResultHash)) {
		t.Fatal("failed final fence disclosed accepted observation")
	}
}
