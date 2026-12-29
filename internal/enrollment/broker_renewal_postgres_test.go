//go:build postgres

package enrollment

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/overlay"
	"github.com/nd4y/syn443-control-plane/internal/policy"
)

func TestSQLBrokerRenewalClosesPendingOperationWithoutReplay(t *testing.T) {
	for _, stage := range []string{"queued", "issued"} {
		t.Run(stage, func(t *testing.T) { checkBrokerRenewal(t, stage) })
	}
}

func TestSQLBrokerRenewalPreservesExistingGrantAndOperation(t *testing.T) {
	for _, stage := range []string{"wrapped", "delivered"} {
		t.Run(stage, func(t *testing.T) { checkBrokerRenewal(t, stage) })
	}
	t.Run("non-broker", func(t *testing.T) {
		o := newOverlayFixture(t)
		o.store.OverlayBrokerPending = true
		brokerRenewalReply(t, o.call(t, false), "fetch", 200)
		overlayReferenceChange(t, o, random(), o.binding.Version+1, o.binding.SecurityEpoch)
		brokerRenewalReply(t, o.call(t, false), "fetch", 403)
		brokerRenewalReply(t, o.call(t, true), "consume", 200)
	})
}

// Use the same canonical bytes for fetch and consume, with a fresh proof each time.
func brokerRenewalBody(t *testing.T, request OverlayRequest) []byte {
	t.Helper()
	raw, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	body, err := policy.Canonical(raw)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func brokerRenewalReply(t *testing.T, r *httptest.ResponseRecorder, path string, want int) string {
	t.Helper()
	if r.Code != want || r.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("%s status %d, want non-cacheable %d", path, r.Code, want)
	}
	if want != 200 {
		code := map[int]string{202: "provisioning_pending", 403: "access_denied", 409: "idempotency_conflict"}[want]
		var status struct {
			Code string `json:"code"`
		}
		if identity.Decode(r.Body.Bytes(), &status, true) != nil || status.Code != code || (want == 202 && r.Header().Get("Retry-After") != "2") {
			t.Fatalf("%s returned unexpected data for %d", path, want)
		}
		return ""
	}
	var reply OverlayReply
	if identity.Decode(r.Body.Bytes(), &reply, true) != nil || reply.Consumed != (path == "consume") || (reply.Envelope != "") != (path == "fetch") {
		t.Fatalf("invalid %s reply", path)
	}
	return reply.Envelope
}

func checkBrokerRenewal(t *testing.T, stage string) {
	ctx := context.Background()
	f, p, m := brokerPolicyFixture(t)
	start := f.now
	f.api.Clock = func() time.Time { return f.now }
	f.store.OverlayBrokerPending = true
	call := func(path string, body []byte, want int) string {
		t.Helper()
		f.now = f.clock
		r := f.fixture.call(t, f.client, "POST", "/v1/device/overlay/"+path, f.session.AccessToken, f.session.Nonce, body)
		return brokerRenewalReply(t, r, path, want)
	}
	if err := p.publish(ctx, f.session.DeviceID, start); err != nil {
		t.Fatal("initial publication", err)
	}
	before := currentBrokerHead(t, m, f.request.Namespace)
	scope, state, used, err := m.readHeadScope(ctx, before)
	if err != nil || state != "queued" || used != 0 {
		t.Fatal("missing initial reservation", err)
	}
	f.scope = scope
	old := OverlayRequest{OperationID: random(), Namespace: before.namespace, Reference: before.reference, Version: before.version}
	body := brokerRenewalBody(t, old)
	call("fetch", body, 202)
	call("consume", body, 403)

	if stage != "queued" {
		f.run(t)
		if f.state(t) != "issued" || f.provider.create != 1 {
			t.Fatal("missing provider issuance")
		}
		call("fetch", body, 202)
		call("consume", body, 403)
	}
	wrapped := stage == "wrapped" || stage == "delivered"
	wantHash := identity.Hash(nil)
	if wrapped {
		if err := m.DeliverReady(ctx, p, f.api.Roots, f.clock); err != nil {
			t.Fatal("initial wrapping", err)
		}
		f.clock = f.clock.Add(time.Second)
		if err := fixtureOwner.QueryRow(`SELECT envelope_hash FROM identity_overlay_grants
 WHERE device=$1 AND reference=$2 AND version=$3 AND envelope IS NOT NULL AND NOT revoked`,
			before.device, old.Reference, old.Version).Scan(&wantHash); err != nil || wantHash == identity.Hash(nil) {
			t.Fatal("missing original grant", err)
		}
		if stage == "delivered" && identity.Hash([]byte(call("fetch", body, 200))) != wantHash {
			t.Fatal("original delivery did not match its grant")
		}
	} else {
		var absent bool
		if err := fixtureOwner.QueryRow(`SELECT NOT EXISTS(SELECT 1 FROM identity_overlay_grants
 WHERE device=$1 AND reference=$2 AND version=$3)`, before.device, old.Reference, old.Version).Scan(&absent); err != nil || !absent {
			t.Fatal("pending operation already had a grant", err)
		}
	}

	f.clock = start.Add(6 * time.Minute)
	f.run(t)
	if stage != "queued" {
		if f.state(t) != "unused" {
			t.Fatal("provider did not confirm an unused key")
		}
		f.run(t)
	}
	if _, state, used, err := m.readHeadScope(ctx, before); err != nil || state != "cleared" || used != 0 {
		t.Fatal("old reference was not cleared unused", err)
	}
	if stage == "queued" && f.provider.create != 0 {
		t.Fatal("expired reservation reached provider")
	}
	if err := m.Schedule(ctx, f.clock); err != nil {
		t.Fatal("schedule renewal", err)
	}
	if err := p.RunOnce(ctx, f.clock); err != nil {
		t.Fatal("publish renewal", err)
	}
	after := currentBrokerHead(t, m, before.namespace)
	if after.namespace != before.namespace || after.reference == old.Reference || after.version != old.Version+1 {
		t.Fatal("renewal changed namespace or did not replace the reference")
	}
	checkGrant := func() {
		t.Helper()
		var closed bool
		if err := fixtureOwner.QueryRow(`SELECT envelope IS NULL AND revoked=$4 AND envelope_hash=$5
 AND namespace=$6 AND owner=$7 AND jkt=$8 AND security_epoch=$9 AND expires_ms=$10
 FROM identity_overlay_grants WHERE device=$1 AND reference=$2 AND version=$3`,
			before.device, old.Reference, old.Version, !wrapped, wantHash, before.namespace, before.owner, before.jkt,
			scope.Binding.SecurityEpoch, scope.DeadlineMs).Scan(&closed); err != nil || !closed {
			t.Fatal("renewal lost or replaced the original addressed grant", err)
		}
	}
	checkGrant()
	call("fetch", body, 409)
	f.store.OverlayBrokerPending = false
	call("fetch", body, 403)
	f.store.OverlayBrokerPending = true
	if stage == "queued" {
		// ACK need not wait for the worker to finish retirement.
		call("consume", body, 200)
	}
	f.run(t)
	if _, state, used, err := m.readHeadScope(ctx, before); err != nil || state != "retired" || used != 0 {
		t.Fatal("old reservation was not retired", err)
	}
	call("fetch", body, 409)
	if stage == "issued" {
		// Simulate a pre-upgrade rotation with no grant and no delivery.
		result, err := fixtureOwner.Exec(`DELETE FROM identity_overlay_grants
 WHERE device=$1 AND reference=$2 AND version=$3 AND namespace=$4
 AND revoked AND envelope IS NULL AND envelope_hash=$5`, before.device, old.Reference, old.Version, before.namespace, identity.Hash(nil))
		if err != nil {
			t.Fatal(err)
		}
		if n, err := result.RowsAffected(); err != nil || n != 1 {
			t.Fatal("missing fixture row for upgrade", err)
		}
	}
	if stage == "issued" || wrapped {
		if err := p.publish(ctx, before.device, f.clock); err != nil {
			t.Fatal("republish current policy", err)
		}
		if !sameBrokerReference(currentBrokerHead(t, m, before.namespace), after) {
			t.Fatal("repair changed the current reference")
		}
		checkGrant()
	}

	next := OverlayRequest{OperationID: random(), Namespace: after.namespace, Reference: after.reference, Version: after.version}
	nextBody := brokerRenewalBody(t, next)
	call("fetch", nextBody, 202)
	call("consume", nextBody, 403)
	changed := old
	changed.OperationID = random()
	otherOperation := brokerRenewalBody(t, changed)
	otherBytes := append(bytes.Clone(body), ' ')
	if stage == "delivered" {
		// A lost successful response already bound the original operation.
		call("consume", otherOperation, 409)
		call("consume", otherBytes, 409)
	}
	call("consume", body, 200)
	call("consume", body, 200)
	call("consume", otherOperation, 409)
	call("consume", otherBytes, 409)
	changed = old
	changed.Namespace = "managed-netbird/" + random()
	call("consume", brokerRenewalBody(t, changed), 403)
	call("fetch", brokerRenewalBody(t, changed), 403)
	changed = old
	changed.Reference = random()
	call("fetch", brokerRenewalBody(t, changed), 403)
	call("consume", brokerRenewalBody(t, changed), 403)
	var bound bool
	if err := fixtureOwner.QueryRow(`SELECT operation_id=$4 AND body_hash=$5 AND consumed_ms IS NOT NULL
 FROM identity_overlay_deliveries WHERE device=$1 AND reference=$2 AND version=$3`,
		before.device, old.Reference, old.Version, old.OperationID, identity.Hash(body)).Scan(&bound); err != nil || !bound {
		t.Fatal("late ACK did not bind the exact old operation", err)
	}
	checkGrant()
	call("fetch", nextBody, 202)

	newScope, state, used, err := m.readHeadScope(ctx, after)
	if err != nil || state != "queued" || used != 0 {
		t.Fatal("old receipt closed the next reservation", err)
	}
	f.scope, f.provider.scope = newScope, newScope
	f.provider.key.ID = "key-b"
	f.provider.key.Revoked, f.provider.key.Valid = false, true
	if err := fixtureOwner.QueryRow(`SELECT gen_random_uuid()::text`).Scan(&f.provider.key.Secret); err != nil {
		t.Fatal(err)
	}
	created := f.provider.create
	f.run(t)
	if f.provider.create != created+1 {
		t.Fatal("new reservation did not issue exactly once")
	}
	if err := m.DeliverReady(ctx, p, f.api.Roots, f.clock); err != nil {
		t.Fatal("wrap new grant", err)
	}
	f.clock = f.clock.Add(time.Second)
	next.OperationID = old.OperationID
	call("fetch", brokerRenewalBody(t, next), 409)
	envelope := call("fetch", nextBody, 200)
	credential, err := overlay.VerifyCredential(envelope, f.api.Roots, newScope.Binding, f.now)
	if err != nil || credential.Value != f.provider.key.Secret {
		t.Fatal("new grant did not contain its own signed credential")
	}
	call("consume", body, 200)
	call("fetch", body, 409)
	if err := m.Schedule(ctx, f.clock); err != nil {
		t.Fatal("reschedule after late ACK", err)
	}
	if call("fetch", nextBody, 200) != envelope {
		t.Fatal("old ACK changed the new delivery")
	}

	// A second actively approved device of the same owner may not use this ACK.
	other := key(t)
	session, _, _ := f.registerWithCapabilities(t, other, f.grant.Template.RequiredCapabilities)
	if err := p.publish(ctx, session.DeviceID, f.now); err != nil {
		t.Fatal("publish second device", err)
	}
	for _, path := range []string{"consume", "fetch"} {
		r := f.fixture.call(t, other, "POST", "/v1/device/overlay/"+path, session.AccessToken, session.Nonce, body)
		brokerRenewalReply(t, r, path, 403)
	}
}
