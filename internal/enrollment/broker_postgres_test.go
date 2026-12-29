//go:build postgres

package enrollment

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/netbirdapi"
	"github.com/nd4y/syn443-control-plane/internal/overlay"
	"github.com/nd4y/syn443-control-plane/internal/policy"
)

type brokerResolverFunc func(context.Context, BrokerScope) (BrokerProvider, func(), error)

func (f brokerResolverFunc) Resolve(ctx context.Context, b BrokerScope) (BrokerProvider, func(), error) {
	return f(ctx, b)
}

type brokerProviderFixture struct {
	t                                                  *testing.T
	scope                                              BrokerScope
	key                                                netbirdapi.SetupKey
	create, find, inspect, disable, remove, removePeer int
	createError, removeError, errorAll                 error
	beforeCreate, beforeDisable                        func()
	peerUnavailable                                    bool
}

var _ BrokerProvider = (*netbirdapi.Client)(nil)

func (p *brokerProviderFixture) Authority() (string, string) {
	return p.scope.Binding.Address.ResourceID, p.scope.Account
}
func (p *brokerProviderFixture) CreateOneOff(ctx context.Context, tag string, _ []string, dispatch netbirdapi.SetupDispatch) (netbirdapi.SetupKey, error) {
	now, err := dispatch(ctx)
	if err != nil || now.IsZero() {
		return netbirdapi.SetupKey{}, ErrConflict
	}
	p.create++
	p.key.Name = "syn443-" + tag
	p.key.Expires = now.Add(24 * time.Hour)
	if p.beforeCreate != nil {
		p.beforeCreate()
	}
	if p.createError != nil {
		return netbirdapi.SetupKey{}, p.createError
	}
	return p.key, p.errorAll
}
func (p *brokerProviderFixture) FindOperation(_ context.Context, tag string) ([]netbirdapi.SetupKey, error) {
	p.find++
	if p.errorAll != nil {
		return nil, p.errorAll
	}
	if p.key.ID == "" || p.key.Name != "syn443-"+tag {
		return nil, nil
	}
	k := p.key
	k.Secret = ""
	return []netbirdapi.SetupKey{k}, nil
}
func (p *brokerProviderFixture) InspectOwned(context.Context, string, string) (netbirdapi.SetupKey, error) {
	p.inspect++
	k := p.key
	k.Secret = ""
	return k, p.errorAll
}
func (p *brokerProviderFixture) DisableOwnedWithObservation(_ context.Context, _, _ string, observe func(netbirdapi.SetupKey) error) (netbirdapi.SetupKey, error) {
	before := p.key
	before.Secret = ""
	if err := observe(before); err != nil {
		return netbirdapi.SetupKey{}, err
	}
	p.disable++
	if p.beforeDisable != nil {
		p.beforeDisable()
	}
	p.key.Valid = false
	p.key.Revoked = true
	k := p.key
	k.Secret = ""
	return k, p.errorAll
}
func (p *brokerProviderFixture) RevokeOwned(context.Context, string, string) error {
	p.remove++
	if p.removeError != nil {
		return p.removeError
	}
	return p.errorAll
}
func (p *brokerProviderFixture) FindOwnedPeer(_ context.Context, tag, key string, start, end time.Time) (netbirdapi.PeerOwnership, error) {
	if p.peerUnavailable {
		return netbirdapi.PeerOwnership{}, &netbirdapi.Error{Code: "ownership_unavailable"}
	}
	return netbirdapi.PeerOwnership{ResourceID: p.scope.Binding.Address.ResourceID, AccountID: p.scope.Account, PeerID: "peer-owned", SetupKeyID: key, OperationName: "syn443-" + tag, EventID: "event-a", RegisteredAt: start.Add(time.Second), CreatedAt: start}, p.errorAll
}
func (p *brokerProviderFixture) RevokeVerifiedPeer(_ context.Context, proof netbirdapi.PeerOwnership) error {
	p.removePeer++
	if proof.PeerID != "peer-owned" || proof.ResourceID != p.scope.Binding.Address.ResourceID || proof.AccountID != p.scope.Account {
		p.t.Fatal("broker borrowed foreign persisted peer evidence")
	}
	return p.errorAll
}

type brokerFixture struct {
	*overlayFixture
	scope    BrokerScope
	worker   *Store
	provider *brokerProviderFixture
	clock    time.Time
}

func newBrokerFixture(t *testing.T) *brokerFixture {
	t.Helper()
	o := newOverlayFixture(t)
	if _, e := fixtureOwner.Exec(`DELETE FROM identity_overlay_grants`); e != nil {
		t.Fatal(e)
	}
	scope := BrokerScope{Binding: o.binding, Owner: Owner(o.grant.Issuer, o.grant.Subject), GrantHash: o.grant.Hash(), ResourceRevision: 1, Account: "account-a", Groups: []string{"group-a"}, DeadlineMs: o.now.Add(5 * time.Minute).UnixMilli()}
	var value [16]byte
	if _, e := rand.Read(value[:]); e != nil {
		t.Fatal(e)
	}
	v := hex.EncodeToString(value[:])
	v = v[:8] + "-" + v[8:12] + "-" + v[12:16] + "-" + v[16:20] + "-" + v[20:]
	worker, e := NewStore(fixtureBroker, o.encryption)
	if e != nil {
		t.Fatal(e)
	}
	return &brokerFixture{o, scope, worker, &brokerProviderFixture{t: t, scope: scope, key: netbirdapi.SetupKey{ID: "key-a", Secret: v, Valid: true, Type: "one-off", UsageLimit: 1, Groups: scope.Groups}}, o.now}
}
func (f *brokerFixture) reserve(t *testing.T) {
	t.Helper()
	tx, e := fixturePublisher.Begin()
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback()
	if e = f.overlayFixture.worker.ReserveOverlayBroker(context.Background(), tx, f.scope, &fixtureConfigurationFence{}, f.clock); e != nil {
		t.Fatal(e)
	}
	if e = tx.Commit(); e != nil {
		t.Fatal(e)
	}
}
func (f *brokerFixture) run(t *testing.T) {
	t.Helper()
	e := f.worker.RunOverlayBrokerOnce(context.Background(), brokerResolverFunc(func(_ context.Context, b BrokerScope) (BrokerProvider, func(), error) {
		if b.GrantHash != f.scope.GrantHash {
			t.Fatal("scope changed")
		}
		return f.provider, func() {}, nil
	}), f.clock)
	if e != nil {
		t.Fatal("broker step", e)
	}
	f.clock = f.clock.Add(6 * time.Second)
}
func (f *brokerFixture) state(t *testing.T) string {
	t.Helper()
	var state string
	if e := fixtureOwner.QueryRow(`SELECT state FROM identity_overlay_broker WHERE device=$1`, f.session.DeviceID).Scan(&state); e != nil {
		t.Fatal(e)
	}
	return state
}
func (f *brokerFixture) retire(t *testing.T) {
	t.Helper()
	tx, e := fixturePublisher.Begin()
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback()
	if e = f.overlayFixture.worker.RetireOverlayBroker(context.Background(), tx, f.session.DeviceID, f.request.Namespace); e != nil {
		t.Fatal(e)
	}
	if e = tx.Commit(); e != nil {
		t.Fatal(e)
	}
}

func TestSQLBrokerDispatchesOnceAfterCommitAndPublishesOnlyCurrentSignedTarget(t *testing.T) {
	f := newBrokerFixture(t)
	f.reserve(t)
	f.reserve(t)
	f.provider.beforeCreate = func() {
		if f.state(t) != "dispatched" {
			t.Fatal("HTTP before durable dispatch commit")
		}
	}
	f.run(t)
	if f.state(t) != "issued" || f.provider.create != 1 {
		t.Fatal("issuance failed")
	}
	var cipher, scope []byte
	if e := fixtureOwner.QueryRow(`SELECT secret,scope FROM identity_overlay_broker`).Scan(&cipher, &scope); e != nil {
		t.Fatal(e)
	}
	if bytes.Contains(cipher, []byte(f.provider.key.Secret)) || bytes.Contains(scope, []byte(f.scope.Account)) {
		t.Fatal("broker stored private plaintext")
	}
	fence := &fixtureConfigurationFence{}
	e := f.overlayFixture.worker.InstallReadyOverlayBroker(context.Background(), f.session.DeviceID, f.request.Reference, 1, f.api.OverlayServiceID, "fixture-root", f.key, f.api.Roots, fence, f.clock)
	if e != nil || fence.calls != 2 {
		t.Fatal("independent addressed installation", e)
	}
	var protected []byte
	if e = fixtureOwner.QueryRow(`SELECT envelope FROM identity_overlay_grants`).Scan(&protected); e != nil {
		t.Fatal(e)
	}
	raw, e := f.overlayFixture.worker.Open(protected, overlayAAD(f.session.DeviceID, f.request.Reference, 1))
	if e != nil {
		t.Fatal(e)
	}
	credential, e := overlay.VerifyCredential(string(raw), f.api.Roots, f.binding, time.UnixMilli(f.scope.DeadlineMs-1))
	if e != nil || credential.Value != f.provider.key.Secret || credential.ExpiresMs != f.scope.DeadlineMs {
		t.Fatal("signed addressed credential or immutable deadline", e)
	}
	if _, e = overlay.VerifyCredential(string(raw), f.api.Roots, f.binding, time.UnixMilli(f.scope.DeadlineMs)); e == nil {
		t.Fatal("broker wrapping extended the original deadline")
	}
	f.run(t)
	if f.provider.create != 1 || f.provider.inspect != 1 {
		t.Fatal("already issued job repeated creation")
	}
}
func TestSQLBrokerLostCreationAndCrashBeforeHTTPOnlyReconcileTheOriginalOperation(t *testing.T) {
	for _, crash := range []bool{false, true} {
		t.Run(map[bool]string{false: "lost-reply", true: "after-commit-before-http"}[crash], func(t *testing.T) {
			f := newBrokerFixture(t)
			f.reserve(t)
			if crash {
				if _, e := fixtureOwner.Exec(`UPDATE identity_overlay_broker SET state='dispatched',dispatched_ms=$1,next_ms=0`, f.now.UnixMilli()); e != nil {
					t.Fatal(e)
				}
				var tag string
				if e := fixtureOwner.QueryRow(`SELECT operation FROM identity_overlay_broker`).Scan(&tag); e != nil {
					t.Fatal(e)
				}
				f.provider.key.Name = "syn443-" + tag
				f.provider.key.Expires = f.now.Add(24 * time.Hour)
			} else {
				f.provider.createError = &netbirdapi.Error{Code: "transport_unavailable", OutcomeUnknown: true}
				f.run(t)
			}
			f.run(t)
			if f.state(t) != "disabled" || f.provider.create > 1 || f.provider.find != 1 {
				t.Fatal("unknown issuance repeated POST")
			}
			f.run(t)
			if f.state(t) != "unused" || f.provider.remove != 0 {
				t.Fatal("usage evidence not durable before DELETE")
			}
			f.provider.removeError = &netbirdapi.Error{Code: "transport_unavailable", OutcomeUnknown: true}
			f.run(t)
			if f.state(t) != "unused" {
				t.Fatal("unknown key deletion lost disabled evidence")
			}
			f.provider.removeError = nil
			f.run(t)
			if f.state(t) != "cleared" || f.provider.create > 1 {
				t.Fatal("owned deletion retry not reconciled")
			}
		})
	}
}
func TestSQLBrokerPersistsPeerBeforeRemovingKeyAndRetiresAfterAuditRetention(t *testing.T) {
	f := newBrokerFixture(t)
	f.reserve(t)
	f.run(t)
	f.provider.key.UsedTimes = 1
	f.provider.peerUnavailable = true
	f.run(t)
	if f.state(t) != "disabled" || f.provider.remove != 0 {
		t.Fatal("missing peer evidence deleted key")
	}
	f.provider.peerUnavailable = false
	f.run(t)
	if f.state(t) != "registered" || f.provider.remove != 0 {
		t.Fatal("peer mapping not persisted first")
	}
	var protected []byte
	if e := fixtureOwner.QueryRow(`SELECT peer_evidence FROM identity_overlay_broker`).Scan(&protected); e != nil || len(protected) == 0 {
		t.Fatal("peer receipt absent", e)
	}
	f.run(t)
	if f.state(t) != "established" || f.provider.remove != 1 || f.provider.removePeer != 0 {
		t.Fatal("credential cleanup removed registered peer")
	}
	f.provider.peerUnavailable = true
	f.retire(t)
	f.run(t)
	if f.state(t) != "retired" || f.provider.removePeer != 1 {
		t.Fatal("retirement depended on expired audit retention")
	}
}

func TestSQLBrokerDeviceRetirementRetriesAfterAttemptCap(t *testing.T) {
	f, policies := issuedBrokerForCleanup(t)
	f.checkCredentialStatus(t, false, 200)
	f.provider.key.UsedTimes = 1
	f.run(t) // Persist the verified peer before removing the one-off key.
	f.run(t)
	if f.state(t) != "established" || f.provider.remove != 1 || f.provider.removePeer != 0 {
		t.Fatal("expected an established peer without an active setup key")
	}
	if err := policies.Schedule(t.Context(), f.clock); err != nil {
		t.Fatal(err)
	}
	f.checkBrokerCopies(t, false, false, true)
	f.now = f.clock
	f.checkCredentialStatus(t, false, 409)
	body, _ := json.Marshal(map[string]string{"requestId": random()})
	expect(t, f.fixture.call(t, f.client, "POST", "/v1/device/revoke", f.session.AccessToken, f.session.Nonce, body), 204)
	f.checkCredentialStatus(t, false, 403)

	// Only fast-forward the counter. The device API must have requested
	// withdrawal and retirement, and the worker must have saved the receipt.
	var receipt []byte
	err := fixtureOwner.QueryRowContext(t.Context(), `UPDATE identity_overlay_broker SET attempts=9999
 WHERE device=$1 AND reference=$2 AND version=$3 AND state='established'
 AND retire AND withdraw_key AND provider_used=1 AND secret IS NULL
 RETURNING peer_evidence`, f.session.DeviceID, f.request.Reference, f.request.Version).Scan(&receipt)
	if err != nil || len(receipt) == 0 {
		t.Fatal("device revoke lost the peer or failed to queue its retirement", err)
	}
	check := func(state, code string, peerCalls, keyCalls int) int64 {
		t.Helper()
		var next int64
		err := fixtureOwner.QueryRowContext(t.Context(), `SELECT b.next_ms
 FROM identity_overlay_broker b JOIN identity_devices d ON d.id=b.device
 WHERE b.device=$1 AND b.reference=$2 AND b.version=$3 AND b.peer_evidence=$4
 AND b.state=$5 AND b.error_code=$6 AND b.attempts=10000 AND b.lease='' AND b.lease_until_ms=0
 AND b.retire AND b.withdraw_key AND NOT d.active
 AND NOT EXISTS (SELECT 1 FROM identity_sessions s WHERE s.device=d.id AND s.active)`,
			f.session.DeviceID, f.request.Reference, f.request.Version, receipt, state, code).Scan(&next)
		if err != nil || f.provider.removePeer != peerCalls || f.provider.remove != keyCalls ||
			f.provider.create != 1 || f.provider.disable != 1 || f.provider.find != 0 {
			t.Fatal("unexpected retirement state or provider calls", state, err, f.provider.removePeer, f.provider.remove)
		}
		f.checkBrokerCopies(t, false, false, true)
		return next
	}

	f.provider.peerUnavailable = true // Only the stored receipt can authorize removal.
	f.provider.errorAll = &netbirdapi.Error{Code: "transport_unavailable", OutcomeUnknown: true}
	failedAt := f.clock
	f.run(t)
	f.provider.errorAll = nil
	next := check("established", "provider_unavailable", 1, 1)
	if next < failedAt.Add(time.Minute).UnixMilli() {
		t.Fatal("exhausted retirement did not back off")
	}
	f.run(t) // Six seconds later, the ordinary retry interval has passed.
	if check("established", "provider_unavailable", 1, 1) != next {
		t.Fatal("early poll moved the retirement deadline")
	}
	f.clock = f.clock.Add(time.Minute)
	f.run(t)
	check("retired", "", 2, 2)
	f.clock = f.clock.Add(time.Minute)
	f.run(t)
	check("retired", "", 2, 2)
	f.now = f.clock
	f.checkCredentialStatus(t, false, 403)
}

func TestSQLBrokerExpiryErasesOnlyEnrollmentValueAndLateCallbackCannotOverwriteLease(t *testing.T) {
	f := newBrokerFixture(t)
	f.reserve(t)
	f.run(t)
	f.clock = f.now.Add(6 * time.Minute)
	f.run(t)
	var cipher []byte
	if e := fixtureOwner.QueryRow(`SELECT secret FROM identity_overlay_broker`).Scan(&cipher); e != nil {
		t.Fatal(e)
	}
	if cipher != nil || f.provider.removePeer != 0 || f.state(t) != "unused" {
		t.Fatal("expired grant retained material or removed peer")
	}
	f = newBrokerFixture(t)
	f.reserve(t)
	f.provider.beforeCreate = func() {
		if _, e := fixtureOwner.Exec(`UPDATE identity_overlay_broker SET lease_until_ms=0`); e != nil {
			t.Fatal(e)
		}
	}
	e := f.worker.RunOverlayBrokerOnce(context.Background(), brokerResolverFunc(func(context.Context, BrokerScope) (BrokerProvider, func(), error) { return f.provider, nil, nil }), f.clock)
	if !errors.Is(e, ErrConflict) || f.state(t) != "dispatched" || f.provider.remove != 0 {
		t.Fatal("late callback overwrote/revoked another lease", e)
	}
	f.provider.beforeCreate = nil
	f.clock = f.clock.Add(time.Minute)
	f.run(t)
	if f.provider.create != 1 || f.state(t) != "disabled" {
		t.Fatal("late callback caused new issuance")
	}
}
func TestSQLBrokerRuntimeRolesAndImmutableScopeCannotBeBorrowed(t *testing.T) {
	f := newBrokerFixture(t)
	f.reserve(t)
	if e := f.worker.BrokerRuntimeRole(context.Background()); e != nil {
		t.Fatal(e)
	}
	for _, s := range []*Store{f.store, f.overlayFixture.worker} {
		if !errors.Is(s.BrokerRuntimeRole(context.Background()), ErrDenied) {
			t.Fatal("foreign runtime role accepted")
		}
	}
	for _, query := range []string{`SELECT scope FROM identity_overlay_broker`, `INSERT INTO identity_overlay_broker(device) VALUES('unowned')`, `UPDATE identity_overlay_broker SET retire=true`} {
		db := fixtureAPI
		if strings.Contains(query, "retire") {
			db = fixtureBroker
		}
		if _, e := db.Exec(query); e == nil {
			t.Fatal("runtime role acquired unrelated authority")
		}
	}
	for _, query := range []string{`SELECT id FROM identity_sessions`, `SELECT id FROM identity_devices`, `UPDATE identity_overlay_broker SET scope_hash='another'`, `UPDATE identity_overlay_broker SET operation='another'`, `DELETE FROM identity_overlay_broker`} {
		if _, e := fixtureBroker.Exec(query); e == nil {
			t.Fatal("provider worker gained identity/immutable/delete authority")
		}
	}
	if _, e := fixtureOwner.Exec(`UPDATE identity_overlay_broker SET deadline_ms=deadline_ms+1`); e == nil {
		t.Fatal("database invariant permitted changed credential deadline")
	}
	raw, e := json.Marshal(f.scope)
	if e != nil {
		t.Fatal(e)
	}
	if strings.Contains(string(raw), f.provider.key.Secret) {
		t.Fatal("scope contains provider secret")
	}
}
func TestSQLBrokerRevokedReservationAndResourceOutageNeverDispatch(t *testing.T) {
	for _, scenario := range []string{"retired", "expired", "outage", "wrong-resource"} {
		t.Run(scenario, func(t *testing.T) {
			f := newBrokerFixture(t)
			f.reserve(t)
			if scenario == "retired" {
				f.retire(t)
			}
			if scenario == "expired" {
				f.clock = f.clock.Add(6 * time.Minute)
			}
			if scenario == "wrong-resource" {
				f.provider.scope.Account = "foreign"
			}
			resolver := brokerResolverFunc(func(context.Context, BrokerScope) (BrokerProvider, func(), error) {
				if scenario == "outage" {
					return nil, nil, ErrUnavailable
				}
				return f.provider, nil, nil
			})
			if e := f.worker.RunOverlayBrokerOnce(context.Background(), resolver, f.clock); e != nil {
				t.Fatal(e)
			}
			if f.provider.create != 0 {
				t.Fatal("withdrawn/foreign/unavailable authority dispatched")
			}
			if scenario == "outage" {
				if f.state(t) != "queued" {
					t.Fatal("pre-dispatch outage destroyed retry authority")
				}
				f.clock = f.clock.Add(6 * time.Second)
				f.run(t)
				if f.provider.create != 1 {
					t.Fatal("known no-dispatch outage did not recover")
				}
			}
		})
	}
}

func TestSQLBrokerDeviceWithdrawalRollsBackWithDevice(t *testing.T) {
	f := newBrokerFixture(t)
	f.reserve(t)
	tx, err := fixtureOwner.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err = tx.Exec("UPDATE identity_devices SET active=false WHERE id=$1", f.session.DeviceID); err != nil {
		t.Fatal(err)
	}
	var stopped bool
	if err = tx.QueryRow("SELECT retire AND withdraw_key FROM identity_overlay_broker WHERE device=$1", f.session.DeviceID).Scan(&stopped); err != nil || !stopped {
		t.Fatal("broker withdrawal was deferred", err)
	}
	if err = tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	f.run(t)
	if f.provider.create != 1 || f.state(t) != "issued" {
		t.Fatal("aborted revocation affected a live reservation")
	}
}

func TestSQLBrokerDeviceRevokeAfterDispatchReconcilesWithoutDelivery(t *testing.T) {
	f := newBrokerFixture(t)
	f.reserve(t)
	f.provider.beforeCreate = func() {
		if f.state(t) != "dispatched" {
			t.Fatal("expected a previously committed dispatch")
		}
		body, _ := json.Marshal(map[string]string{"requestId": random()})
		expect(t, f.fixture.call(t, f.client, "POST", "/v1/device/revoke", f.session.AccessToken, f.session.Nonce, body), 204)
	}
	f.run(t)
	var safe bool
	if err := fixtureOwner.QueryRow(`SELECT retire AND withdraw_key AND secret IS NULL AND provider_id<>''
		FROM identity_overlay_broker WHERE device=$1`, f.session.DeviceID).Scan(&safe); err != nil || !safe {
		t.Fatal("late provider response lost ownership or restored the credential", err)
	}
	f.run(t)
	f.run(t)
	if f.state(t) != "retired" || f.provider.create != 1 || f.provider.disable != 1 || f.provider.removePeer != 0 {
		t.Fatal("dispatched operation was not reconciled exactly once")
	}
}

func TestSQLBrokerDeviceRevokeAfterClaimPreventsDispatchBeforeSchedule(t *testing.T) {
	for _, mode := range []string{"device", "owner-cleanup"} {
		t.Run(mode, func(t *testing.T) {
			f := newBrokerFixture(t)
			f.reserve(t)
			// Resolve is called after the worker committed its lease, but
			// before dispatch. No scheduler or direct SQL withdrawal intervenes.
			resolved := false
			var leaseUntil int64
			resolver := brokerResolverFunc(func(_ context.Context, scope BrokerScope) (BrokerProvider, func(), error) {
				var claimed bool
				err := fixtureOwner.QueryRow(`SELECT d.active AND b.state='queued' AND b.lease<>''
					AND b.lease_until_ms>$2 AND b.deadline_ms>b.lease_until_ms AND b.dispatched_ms=0
					AND NOT b.retire AND NOT b.withdraw_key, b.lease_until_ms
					FROM identity_overlay_broker b JOIN identity_devices d ON d.id=b.device
					WHERE b.device=$1`, f.session.DeviceID, f.clock.UnixMilli()).Scan(&claimed, &leaseUntil)
				if err != nil || !claimed || resolved || scope.Binding.Address.DeviceID != f.session.DeviceID {
					t.Fatal("expected a single active, claimed reservation", err)
				}
				resolved = true
				client, token, nonce := f.client, f.session.AccessToken, f.session.Nonce
				path := "/v1/device/revoke"
				body, _ := json.Marshal(map[string]string{"requestId": random()})
				if mode == "owner-cleanup" {
					path = "/v1/identity/devices/revoke"
					client = key(t)
					token = f.token(client)
					body, _ = json.Marshal(Cleanup{random(), []string{f.binding.KeyThumbprint}})
					challenge := f.fixture.call(t, client, "POST", path, token, "", body)
					expect(t, challenge, 401)
					nonce = challenge.Header().Get("DPoP-Nonce")
				}
				// Repeat with the same request and a fresh proof. Neither
				// successful response may leave dispatch authority behind.
				for range 2 {
					expect(t, f.fixture.call(t, client, "POST", path, token, nonce, body), 204)
					var withdrawn bool
					err := fixtureOwner.QueryRow(`SELECT NOT d.active AND b.retire AND b.withdraw_key
						AND b.dispatched_ms=0 AND b.secret IS NULL
						FROM identity_overlay_broker b JOIN identity_devices d ON d.id=b.device
						WHERE b.device=$1`, f.session.DeviceID).Scan(&withdrawn)
					if err != nil || !withdrawn {
						t.Error("revocation acknowledged before broker withdrawal", err)
					}
				}
				if f.call(t, false).Code != 403 {
					t.Fatal("revoked session could still request a setup credential")
				}
				return f.provider, nil, nil
			})
			err := f.worker.RunOverlayBrokerOnce(context.Background(), resolver, f.clock)
			if !resolved || f.provider.create != 0 || !errors.Is(err, ErrConflict) {
				t.Fatal("revoked reservation crossed the dispatch fence", err)
			}
			// Reclaim the abandoned lease while the original setup deadline is
			// still live. This must not rely on a later publisher sweep either.
			f.clock = time.UnixMilli(leaseUntil)
			f.run(t)
			var retired bool
			err = fixtureOwner.QueryRow(`SELECT state='retired' AND dispatched_ms=0 AND provider_id=''
				AND secret IS NULL AND deadline_ms>$2 FROM identity_overlay_broker WHERE device=$1`,
				f.session.DeviceID, f.clock.UnixMilli()).Scan(&retired)
			if err != nil || !retired || f.provider.create != 0 {
				t.Fatal("retry after lease expiry restored revoked enrollment authority", err)
			}
		})
	}
}

// The worker advances its injected clock by elapsed time. Observe a blocked
// dispatch before the boundary and release the row only after it has passed.
func dispatchWithBrokerLock(t *testing.T, f *brokerFixture, boundary time.Duration, change func(*sql.Tx, string)) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	lock, err := fixtureOwner.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	resolved, locked, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	resolver := brokerResolverFunc(func(ctx context.Context, _ BrokerScope) (BrokerProvider, func(), error) {
		close(resolved)
		select {
		case <-locked:
			return f.provider, nil, nil
		case <-ctx.Done():
			return nil, nil, ctx.Err()
		}
	})
	var result error
	before := time.Now()
	go func() {
		defer close(done)
		result = f.worker.RunOverlayBrokerOnce(ctx, resolver, f.clock)
	}()
	defer func() {
		cancel()
		_ = lock.Rollback()
		<-done
	}()
	select {
	case <-resolved:
	case <-done:
		t.Fatal("worker stopped before resolving the claimed reservation", result)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	afterClaim := time.Now()
	var pid int
	var lease string
	err = lock.QueryRowContext(ctx, `SELECT pg_backend_pid(),lease FROM identity_overlay_broker
		WHERE device=$1 AND reference=$2 AND version=$3 AND state='queued' AND attempts=1
		AND lease<>'' AND lease_until_ms>$4 AND dispatched_ms=0 AND NOT retire AND NOT withdraw_key FOR UPDATE`,
		f.session.DeviceID, f.request.Reference, f.request.Version, f.clock.Add(12*time.Second).UnixMilli()).Scan(&pid, &lease)
	if err != nil {
		t.Fatal("expected the worker to own a live dispatch lease", err)
	}
	close(locked)
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		var waiting bool
		err = fixtureOwner.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM pg_stat_activity
			WHERE usename='syn443_overlay_worker' AND $1::int=ANY(pg_blocking_pids(pid)))`, pid).Scan(&waiting)
		if err != nil || boundary > 0 && time.Since(before) >= boundary {
			t.Fatal("could not observe dispatch waiting before expiry", err)
		}
		if waiting {
			break
		}
		select {
		case <-done:
			t.Fatal("worker ignored the locked reservation", result)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-ticker.C:
		}
	}
	if change != nil {
		change(lock, lease)
	}
	if boundary > 0 {
		select {
		case <-time.After(time.Until(afterClaim.Add(boundary))):
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	if err = lock.Commit(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
		return result
	case <-ctx.Done():
		t.Fatal(ctx.Err())
		return ctx.Err()
	}
}

func requireUndispatchedBroker(t *testing.T, f *brokerFixture, state, lease string, until int64) {
	t.Helper()
	var unchanged bool
	err := fixtureOwner.QueryRowContext(t.Context(), `SELECT state=$2 AND lease=$3 AND lease_until_ms=$4
		AND attempts=1 AND NOT retire AND NOT withdraw_key AND dispatched_ms=0 AND error_code=''
		AND provider_id='' AND provider_expires_ms=0 AND provider_used=0 AND secret IS NULL AND peer_evidence IS NULL
		AND NOT EXISTS(SELECT FROM identity_overlay_grants WHERE device=$1)
		FROM identity_overlay_broker WHERE device=$1`, f.session.DeviceID, state, lease, until).Scan(&unchanged)
	p := f.provider
	if err != nil || !unchanged || p.create != 0 || p.find != 0 || p.inspect != 0 || p.disable != 0 || p.remove != 0 || p.removePeer != 0 {
		t.Fatal("unexpected provider call, delivery or lease change", err)
	}
}

func TestSQLBrokerDispatchCommitBoundaries(t *testing.T) {
	for _, mode := range []string{"request-expired", "lease-expired", "before-expiry"} {
		t.Run(mode, func(t *testing.T) {
			f := newBrokerFixture(t)
			if mode != "lease-expired" {
				f.scope.DeadlineMs = f.clock.Add(time.Second).UnixMilli()
			}
			f.reserve(t)
			ctx := t.Context()
			j, err := f.worker.claimBroker(ctx, f.clock)
			if err != nil || j == nil {
				t.Fatal("missing reservation", err)
			}
			var until int64
			if err := fixtureOwner.QueryRowContext(ctx, `SELECT lease_until_ms
				FROM identity_overlay_broker WHERE device=$1 AND lease=$2`, j.device, j.lease).Scan(&until); err != nil {
				t.Fatal(err)
			}
			before := min(until, j.deadline) - 1
			calls := 0
			send, err := f.worker.dispatchBroker(ctx, j, func() time.Time {
				calls++
				if calls == 1 || mode == "before-expiry" {
					return time.UnixMilli(before)
				}
				return time.UnixMilli(before + 1)
			})
			state, lease := "dispatched", j.lease
			switch mode {
			case "request-expired":
				state, lease, until = "cleared", "", 0
				if !send.IsZero() || err != nil {
					t.Fatal("expired request not closed", err)
				}
			case "lease-expired":
				if !send.IsZero() || !errors.Is(err, ErrConflict) {
					t.Fatal("expired lease allowed a provider request", err)
				}
			default:
				if err != nil || send.UnixMilli() != before {
					t.Fatal("timely dispatch denied", err)
				}
			}
			var ok bool
			err = fixtureOwner.QueryRowContext(ctx, `SELECT state=$2 AND lease=$3 AND lease_until_ms=$4
				AND dispatched_ms=$5 AND secret IS NULL AND provider_id=''
				FROM identity_overlay_broker WHERE device=$1`, j.device, state, lease, until, before).Scan(&ok)
			if err != nil || !ok || calls != 2 {
				t.Fatal("unexpected durable dispatch state", err)
			}
		})
	}
}

func TestSQLBrokerExpiryWhileWaitingForDispatchPreventsCreation(t *testing.T) {
	f := newBrokerFixture(t)
	const lifetime = 3 * time.Second
	f.scope.DeadlineMs = f.clock.Add(lifetime).UnixMilli()
	f.provider.scope = f.scope
	f.reserve(t)
	if err := dispatchWithBrokerLock(t, f, lifetime, nil); err != nil {
		t.Fatal("expired reservation was not closed locally", err)
	}
	requireUndispatchedBroker(t, f, "cleared", "", 0)
	f.clock = f.clock.Add(time.Minute)
	f.run(t)
	requireUndispatchedBroker(t, f, "cleared", "", 0)
}

func TestSQLBrokerLeaseExpiryWhileWaitingForDispatchPreventsCreation(t *testing.T) {
	f := newBrokerFixture(t)
	f.reserve(t)
	const lifetime = 3 * time.Second
	until := f.clock.Add(lifetime).UnixMilli()
	var original string
	err := dispatchWithBrokerLock(t, f, lifetime, func(tx *sql.Tx, lease string) {
		original = lease
		// Shorten this exact lease while the reservation is still valid.
		if _, err := tx.ExecContext(t.Context(), `UPDATE identity_overlay_broker SET lease_until_ms=$3
			WHERE device=$1 AND lease=$2`, f.session.DeviceID, lease, until); err != nil {
			t.Fatal(err)
		}
	})
	if !errors.Is(err, ErrConflict) {
		t.Fatal("expired lease authorized dispatch", err)
	}
	requireUndispatchedBroker(t, f, "queued", original, until)
	f.clock = time.UnixMilli(until)
	f.run(t)
	if f.provider.create != 1 || f.state(t) != "issued" {
		t.Fatal("a fresh lease could not issue the still-valid reservation")
	}
}

func TestSQLBrokerLostLeaseWhileWaitingForDispatchCannotOverwriteSuccessor(t *testing.T) {
	f := newBrokerFixture(t)
	f.reserve(t)
	successor, until := random(), f.clock.Add(time.Minute).UnixMilli()
	err := dispatchWithBrokerLock(t, f, 0, func(tx *sql.Tx, lease string) {
		if _, err := tx.ExecContext(t.Context(), `UPDATE identity_overlay_broker SET lease=$3,lease_until_ms=$4
			WHERE device=$1 AND lease=$2`, f.session.DeviceID, lease, successor, until); err != nil {
			t.Fatal(err)
		}
	})
	if !errors.Is(err, ErrConflict) {
		t.Fatal("worker retained authority after losing its lease", err)
	}
	requireUndispatchedBroker(t, f, "queued", successor, until)
}

func TestSQLBrokerTimelyDispatchAfterWaitCreatesOnce(t *testing.T) {
	f := newBrokerFixture(t)
	f.reserve(t)
	var committed bool
	f.provider.beforeCreate = func() {
		err := fixtureOwner.QueryRowContext(t.Context(), `SELECT state='dispatched' AND dispatched_ms>=created_ms
			AND dispatched_ms<deadline_ms AND dispatched_ms<lease_until_ms
			FROM identity_overlay_broker WHERE device=$1`, f.session.DeviceID).Scan(&committed)
		if err != nil {
			t.Error("could not inspect committed dispatch", err)
		}
	}
	if err := dispatchWithBrokerLock(t, f, 0, nil); err != nil || !committed || f.provider.create != 1 || f.state(t) != "issued" {
		t.Fatal("timely worker did not commit exactly one dispatch before provider creation", err)
	}
	f.clock = f.clock.Add(time.Minute)
	f.run(t)
	if f.provider.create != 1 || f.provider.inspect != 1 || f.state(t) != "issued" {
		t.Fatal("next worker failed to reuse the issued key")
	}
}

func TestSQLBrokerIndependentPublicationRejectsChangedGrantPolicyExpiryAndLateFence(t *testing.T) {
	for _, scenario := range []string{"grant", "policy", "expiry", "fence"} {
		t.Run(scenario, func(t *testing.T) {
			f := newBrokerFixture(t)
			f.reserve(t)
			f.run(t)
			fence := &fixtureConfigurationFence{}
			switch scenario {
			case "grant":
				if _, e := fixtureOwner.Exec(`UPDATE identity_accounts SET grant_hash=$1`, random()); e != nil {
					t.Fatal(e)
				}
			case "policy":
				f.legacyPublication(t, func(p *policy.Payload) {
					p.RequiredCapabilities = []string{"engine-config.v1", "tun.lease.v1", "policy.keybound.v2"}
				})
			case "expiry":
				f.clock = f.clock.Add(6 * time.Minute)
			case "fence":
				fence.lock = func(context.Context, *sql.Tx, time.Time) error { return ErrDenied }
			}
			e := f.overlayFixture.worker.InstallReadyOverlayBroker(context.Background(), f.session.DeviceID, f.request.Reference, 1, f.api.OverlayServiceID, "fixture-root", f.key, f.api.Roots, fence, f.clock)
			if e == nil {
				t.Fatal("withdrawn scope published")
			}
			var count int
			if e = fixtureOwner.QueryRow(`SELECT count(*) FROM identity_overlay_grants`).Scan(&count); e != nil || count != 0 {
				t.Fatal("rejected grant persisted", e)
			}
		})
	}
}

func TestSQLBrokerReservationRejectsForeignIdentityChangedApprovalAndQuota(t *testing.T) {
	for _, scenario := range []string{"wrong-role", "owner", "jkt", "owner-tag", "grant", "inactive", "fence", "changed-reference", "quota"} {
		t.Run(scenario, func(t *testing.T) {
			f := newBrokerFixture(t)
			scope := f.scope
			fence := &fixtureConfigurationFence{}
			db := fixturePublisher
			switch scenario {
			case "wrong-role":
				db = fixtureAPI
			case "owner":
				scope.Owner = random()
			case "jkt":
				scope.Binding.KeyThumbprint = random()
			case "owner-tag":
				scope.Binding.Address.OwnerTag = random()
			case "grant":
				scope.GrantHash = random()
			case "inactive":
				if _, e := fixtureOwner.Exec(`UPDATE identity_devices SET active=false`); e != nil {
					t.Fatal(e)
				}
			case "fence":
				fence.lock = func(context.Context, *sql.Tx, time.Time) error { return ErrDenied }
			case "changed-reference":
				f.reserve(t)
				scope.Groups = []string{"changed-group"}
			case "quota":
				for i := 0; i < 16; i++ {
					f.scope.Binding.Reference = random()
					f.reserve(t)
				}
				scope.Binding.Reference = random()
			}
			tx, e := db.Begin()
			if e != nil {
				t.Fatal(e)
			}
			defer tx.Rollback()
			if e = f.overlayFixture.worker.ReserveOverlayBroker(context.Background(), tx, scope, fence, f.now); e == nil {
				t.Fatal("foreign/unapproved/over-quota reservation accepted")
			}
		})
	}
}

func TestSQLBrokerUnknownCreationNeverUsesMissingOrMultipleRecordsAsFreshAuthority(t *testing.T) {
	f := newBrokerFixture(t)
	f.reserve(t)
	f.provider.createError = &netbirdapi.Error{Code: "transport", OutcomeUnknown: true}
	f.run(t)
	f.provider.key.ID = ""
	f.run(t)
	f.run(t)
	if f.state(t) != "uncertain" || f.provider.create != 1 || f.provider.remove != 0 {
		t.Fatal("absent metadata caused speculative issuance/deletion")
	}
	f.clock = f.now.Add(27 * time.Hour)
	f.run(t)
	if f.state(t) != "blocked" || f.provider.create != 1 {
		t.Fatal("unknown outcome not bounded/dead-lettered")
	}
}

// Keep SQL transaction interfaces concrete: fixture callbacks cannot substitute
// their own device/account grant or return a public ready boolean.
var _ ApprovalFence = (*fixtureConfigurationFence)(nil)

func TestSQLBrokerPendingIsOptInCurrentPolicyOwnedAndDoesNotAcknowledgeConsumption(t *testing.T) {
	f := newBrokerFixture(t)
	expect(t, f.call(t, false), 403)
	f.reserve(t)
	expect(t, f.call(t, false), 403)
	f.store.OverlayBrokerPending = true
	reply := f.call(t, false)
	expect(t, reply, 202)
	if reply.Header().Get("Retry-After") != "2" {
		t.Fatal("pending poll was not bounded")
	}
	expect(t, f.call(t, true), 403)
	original := f.request
	f.request.Reference = random()
	expect(t, f.call(t, false), 403)
	f.request = original
	f.retire(t)
	expect(t, f.call(t, false), 409)
	var delivered int
	if e := fixtureOwner.QueryRow(`SELECT count(*) FROM identity_overlay_deliveries`).Scan(&delivered); e != nil || delivered != 0 {
		t.Fatal("pending/denied request created delivery/consumption evidence", e)
	}
}
func TestSQLBrokerExpiredPendingKeyIsNotADeviceSessionRevocation(t *testing.T) {
	f := newBrokerFixture(t)
	f.reserve(t)
	f.store.OverlayBrokerPending = true
	f.now = f.now.Add(6 * time.Minute)
	f.api.Clock = func() time.Time { return f.now }
	expect(t, f.call(t, false), 409)
	// Ordinary current policy remains independently authorized after the
	// optional overlay credential expires; no secret or registration is invented.
	reply := f.fixture.call(t, f.client, "GET", "/v1/device/policy", f.session.AccessToken, f.session.Nonce, nil)
	expect(t, reply, 200)
}
func TestSQLBrokerAccountWithdrawalQueuesRetirementWithoutConfigRefreshChurn(t *testing.T) {
	f := newBrokerFixture(t)
	f.reserve(t)
	f.run(t)
	f.provider.key.UsedTimes = 1
	f.run(t)
	f.run(t)
	if e := f.overlayFixture.worker.RetireWithdrawnOverlayBrokers(context.Background(), f.clock); e != nil {
		t.Fatal(e)
	}
	var retired bool
	if e := fixtureOwner.QueryRow(`SELECT retire FROM identity_overlay_broker`).Scan(&retired); e != nil || retired {
		t.Fatal("live owner was retired", e)
	}
	if _, e := fixtureOwner.Exec(`UPDATE identity_devices SET active=false`); e != nil {
		t.Fatal(e)
	}
	if e := f.overlayFixture.worker.RetireWithdrawnOverlayBrokers(context.Background(), f.clock); e != nil {
		t.Fatal(e)
	}
	f.run(t)
	if f.state(t) != "retired" || f.provider.removePeer != 1 {
		t.Fatal("withdrawal did not reach owned provider cleanup")
	}
}

func (f *brokerFixture) withdrawKey(t *testing.T) {
	t.Helper()
	if _, e := fixturePublisher.Exec(`UPDATE identity_overlay_broker SET withdraw_key=true WHERE device=$1`, f.session.DeviceID); e != nil {
		t.Fatal(e)
	}
}

func TestSQLBrokerChangedGrantWithdrawsOnlyEnrollmentAuthority(t *testing.T) {
	for _, used := range []int64{0, 1} {
		t.Run(formatInt(used), func(t *testing.T) {
			f := newBrokerFixture(t)
			f.reserve(t)
			f.run(t)
			f.provider.key.UsedTimes = used
			if _, e := fixtureOwner.Exec(`UPDATE identity_accounts SET grant_hash=$1`, random()); e != nil {
				t.Fatal(e)
			}
			if e := f.overlayFixture.worker.RetireWithdrawnOverlayBrokers(context.Background(), f.clock); e != nil {
				t.Fatal(e)
			}
			var retire, withdrawn bool
			if e := fixtureOwner.QueryRow(`SELECT retire,withdraw_key FROM identity_overlay_broker`).Scan(&retire, &withdrawn); e != nil || retire || !withdrawn {
				t.Fatal("changed grant confused credential withdrawal with peer retirement", e)
			}
			f.run(t)
			f.run(t)
			expected := "cleared"
			if used == 1 {
				expected = "established"
			}
			if f.state(t) != expected || f.provider.create != 1 || f.provider.disable != 1 || f.provider.remove != 1 || f.provider.removePeer != 0 {
				t.Fatal("withdrawal lost registered identity or repeated enrollment")
			}
			if _, e := fixturePublisher.Exec(`UPDATE identity_overlay_broker SET withdraw_key=false`); e == nil {
				t.Fatal("withdrawal was reversible")
			}
			if _, e := fixtureBroker.Exec(`UPDATE identity_overlay_broker SET withdraw_key=true`); e == nil {
				t.Fatal("provider worker acquired withdrawal authority")
			}
		})
	}
}

func TestSQLBrokerQueuedWithdrawalAndInFlightCreationNeverExposeASetupValue(t *testing.T) {
	for _, dispatched := range []bool{false, true} {
		t.Run(map[bool]string{false: "queued", true: "in-flight"}[dispatched], func(t *testing.T) {
			f := newBrokerFixture(t)
			f.reserve(t)
			if dispatched {
				f.provider.beforeCreate = func() { f.withdrawKey(t) }
			} else {
				f.withdrawKey(t)
			}
			f.run(t)
			var secret []byte
			if e := fixtureOwner.QueryRow(`SELECT secret FROM identity_overlay_broker WHERE lease='' AND lease_until_ms=0`).Scan(&secret); e != nil || len(secret) != 0 {
				t.Fatal("withdrawal retained the lease or exposed the setup value", e)
			}
			if !dispatched && (f.state(t) != "cleared" || f.provider.create != 0) {
				t.Fatal("queued withdrawn request dispatched")
			}
			if dispatched {
				f.run(t)
				f.run(t)
				if f.state(t) != "cleared" || f.provider.create != 1 || f.provider.disable != 1 || f.provider.removePeer != 0 {
					t.Fatal("in-flight withdrawal not reconciled")
				}
			}
		})
	}
}

func TestSQLBrokerWithdrawalBlocksPreviouslyWrappedCredentialButStillAllowsErasureACK(t *testing.T) {
	f := newBrokerFixture(t)
	f.store.OverlayBrokerPending = true
	f.reserve(t)
	f.run(t)
	if e := f.overlayFixture.worker.InstallReadyOverlayBroker(context.Background(), f.session.DeviceID, f.request.Reference, 1, f.api.OverlayServiceID, "fixture-root", f.key, f.api.Roots, &fixtureConfigurationFence{}, f.clock); e != nil {
		t.Fatal(e)
	}
	// Fetch creates the original operation. Withdrawal must fence the durable
	// addressed copy too, while allowing that same operation's erasure ACK.
	// The broker clock advanced during its HTTP/publisher steps. The API must
	// observe a later trusted instant, not the fixture's original fixed instant.
	f.now = f.clock.Add(time.Second)
	f.api.Clock = func() time.Time { return f.now }
	expect(t, f.call(t, false), 200)
	f.withdrawKey(t)
	expect(t, f.call(t, false), 409)
	expect(t, f.call(t, true), 200)
}

func TestSQLBrokerOwnClockCannotRollBackOrModifyIdentityClock(t *testing.T) {
	f := newBrokerFixture(t)
	first, e := f.worker.BrokerNow(context.Background(), f.now)
	if e != nil {
		t.Fatal(e)
	}
	second, e := f.worker.BrokerNow(context.Background(), f.now.Add(-time.Hour))
	if e != nil || !first.Equal(second) {
		t.Fatal("broker clock moved backward", e)
	}
	if _, e := fixtureBroker.Exec(`UPDATE identity_clock SET second=0`); e == nil {
		t.Fatal("provider worker modified identity clock")
	}
	if _, e := f.store.BrokerNow(context.Background(), f.now); e == nil {
		t.Fatal("API acquired broker scheduling clock")
	}
}

func TestSQLBrokerPublisherReservationPrivilegesSurviveUpgrade(t *testing.T) {
	f := newBrokerFixture(t)
	ctx := t.Context()
	publisher := func() error { return f.overlayFixture.worker.RuntimeRole(ctx, true) }
	if err := publisher(); err != nil {
		t.Fatal("publisher startup with current grants", err)
	}
	// Recreate the previous table-wide permission. A column GRANT alone
	// would leave it in effect on an upgraded installation.
	if _, err := fixtureOwner.Exec(`GRANT INSERT ON identity_overlay_broker TO syn443_identity_publisher`); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := fixtureOwner.Exec(brokerRoles); err != nil {
			t.Error(err)
		}
	}()
	if !errors.Is(publisher(), ErrDenied) {
		t.Fatal("publisher started before the old INSERT was revoked")
	}
	for range 2 {
		if _, err := fixtureOwner.Exec(brokerRoles); err != nil {
			t.Fatal(err)
		}
		if err := publisher(); err != nil {
			t.Fatal("publisher startup after broker grant migration", err)
		}
	}
	f.reserve(t)
	f.reserve(t)
	var clean bool
	if err := fixtureOwner.QueryRow(`SELECT state='queued' AND attempts=0 AND dispatched_ms=0
	 AND provider_id='' AND provider_used=0 AND provider_expires_ms=0 AND secret IS NULL
	 AND peer_evidence IS NULL AND NOT retire AND NOT withdraw_key
	 FROM identity_overlay_broker WHERE device=$1`, f.session.DeviceID).Scan(&clean); err != nil || !clean {
		t.Fatal("reservation did not use clean worker defaults", err)
	}
	for _, query := range []string{
		`INSERT INTO identity_overlay_broker(device,reference,version,owner,jkt,namespace,resource,resource_revision,
		 scope_hash,scope,operation,deadline_ms,created_ms,next_ms,security_epoch,grant_hash,state,retire,
		 attempts,dispatched_ms,provider_id,provider_used,provider_expires_ms,peer_evidence)
		 SELECT device,reference,version+1,owner,jkt,namespace,resource,resource_revision,scope_hash,scope,
		 operation||'-other',deadline_ms,created_ms,next_ms,security_epoch,grant_hash,'retired',true,4,created_ms,
		 'synthetic-provider',1,deadline_ms,decode(repeat('01',64),'hex') FROM identity_overlay_broker WHERE device=$1`,
		`UPDATE identity_overlay_broker SET state='retired' WHERE device=$1`,
		`UPDATE identity_overlay_broker SET peer_evidence=decode(repeat('01',64),'hex') WHERE device=$1`,
	} {
		_, err := fixturePublisher.Exec(query, f.session.DeviceID)
		var pg interface{ SQLState() string }
		if !errors.As(err, &pg) || pg.SQLState() != "42501" {
			t.Fatal("publisher must lack permission to record broker outcomes")
		}
	}
	// The dedicated worker can still record the proof and retire the peer.
	f.run(t)
	f.provider.key.UsedTimes = 1
	f.run(t)
	if f.state(t) != "registered" {
		t.Fatal("worker could not record the peer")
	}
	f.retire(t)
	f.run(t)
	if f.state(t) != "retired" || f.provider.removePeer != 1 {
		t.Fatal("worker did not retire the peer")
	}

	worker := func() error { return f.worker.BrokerRuntimeRole(ctx) }
	api := func() error { return f.store.RuntimeRole(ctx, false) }
	for _, change := range []struct {
		role, privilege string
		required        bool
		check           func() error
	}{
		{"syn443_identity_publisher", "INSERT(peer_evidence)", false, publisher},
		{"syn443_identity_publisher", "INSERT(scope)", true, publisher},
		{"syn443_identity_publisher", "UPDATE(state)", false, publisher},
		{"syn443_identity_publisher", "UPDATE(withdraw_key)", true, publisher},
		{"syn443_overlay_worker", "INSERT(device)", false, worker},
		{"syn443_overlay_worker", "UPDATE(grant_hash)", false, worker},
		{"syn443_overlay_worker", "UPDATE(provider_used)", true, worker},
		{"syn443_identity_api", "INSERT(device)", false, api},
		{"syn443_identity_api", "UPDATE(state)", false, api},
	} {
		apply := "GRANT " + change.privilege + " ON identity_overlay_broker TO " + change.role
		restore := "REVOKE " + change.privilege + " ON identity_overlay_broker FROM " + change.role
		if change.required {
			apply, restore = restore, apply
		}
		if _, err := fixtureOwner.Exec(apply); err != nil {
			t.Fatal(err)
		}
		denied := change.check()
		if _, err := fixtureOwner.Exec(restore); err != nil {
			t.Fatal(err)
		}
		if !errors.Is(denied, ErrDenied) || change.check() != nil {
			t.Fatal("incorrect startup decision after", apply)
		}
	}
}

func TestSQLBrokerStartupRejectsAccidentallyBroadenedApiAndWorkerPrivileges(t *testing.T) {
	f := newBrokerFixture(t)
	if e := f.store.RuntimeRole(context.Background(), false); e != nil {
		t.Fatal(e)
	}
	if e := f.worker.BrokerRuntimeRole(context.Background()); e != nil {
		t.Fatal(e)
	}
	if _, e := fixtureOwner.Exec(`GRANT SELECT(secret) ON identity_overlay_broker TO syn443_identity_api`); e != nil {
		t.Fatal(e)
	}
	defer func() {
		if _, e := fixtureOwner.Exec(`REVOKE SELECT(secret) ON identity_overlay_broker FROM syn443_identity_api`); e != nil {
			t.Error(e)
		}
	}()
	if !errors.Is(f.store.RuntimeRole(context.Background(), false), ErrDenied) {
		t.Fatal("API started with provider setup-secret read authority")
	}
	if _, e := fixtureOwner.Exec(`GRANT UPDATE(reference) ON identity_overlay_reference_heads TO syn443_overlay_worker`); e != nil {
		t.Fatal(e)
	}
	defer func() {
		if _, e := fixtureOwner.Exec(`REVOKE UPDATE(reference) ON identity_overlay_reference_heads FROM syn443_overlay_worker`); e != nil {
			t.Error(e)
		}
	}()
	if !errors.Is(f.worker.BrokerRuntimeRole(context.Background()), ErrDenied) {
		t.Fatal("provider worker started with policy reference authority")
	}
}

func TestSQLBrokerRegistrationRacingWithdrawalPreservesPeerAndMissingOwnershipNeverDeletes(t *testing.T) {
	for _, missing := range []bool{false, true} {
		t.Run(map[bool]string{false: "verified", true: "missing-audit"}[missing], func(t *testing.T) {
			f := newBrokerFixture(t)
			f.reserve(t)
			f.run(t)
			f.withdrawKey(t)
			f.provider.beforeDisable = func() { f.provider.key.UsedTimes = 1 }
			f.provider.peerUnavailable = missing
			f.run(t)
			if missing {
				if f.state(t) != "disabled" || f.provider.remove != 0 || f.provider.removePeer != 0 {
					t.Fatal("missing ownership caused destructive cleanup")
				}
				f.provider.peerUnavailable = false
				f.run(t)
			}
			f.run(t)
			if f.state(t) != "established" || f.provider.create != 1 || f.provider.removePeer != 0 {
				t.Fatal("registration race deleted or re-enrolled peer")
			}
		})
	}
}

func issuedBrokerForCleanup(t *testing.T) (*brokerFixture, *BrokerPolicies) {
	t.Helper()
	f, p, m := brokerPolicyFixture(t)
	if err := p.publish(t.Context(), f.session.DeviceID, f.now); err != nil {
		t.Fatal(err)
	}
	h := currentBrokerHead(t, m, f.request.Namespace)
	b, state, _, err := m.readHeadScope(t.Context(), h)
	if err != nil || state != "queued" {
		t.Fatal("missing reservation", err)
	}
	f.scope, f.binding = b, b.Binding
	f.request.Reference, f.request.Version = h.reference, h.version
	f.store.OverlayBrokerPending = true
	f.run(t)
	if err = m.DeliverReady(t.Context(), p, f.api.Roots, f.clock); err != nil {
		t.Fatal(err)
	}
	f.clock = f.clock.Add(time.Second)
	f.api.Clock = func() time.Time { return f.clock }
	return f, m
}

func (f *brokerFixture) checkBrokerCopies(t *testing.T, raw, wrapped, used bool) {
	t.Helper()
	var hasRaw, hasWrapped, hasUse bool
	err := fixtureOwner.QueryRow(`SELECT b.secret IS NOT NULL,g.envelope IS NOT NULL,b.provider_used=1
 FROM identity_overlay_broker b JOIN identity_overlay_grants g USING(device,reference,version)
 WHERE b.device=$1 AND b.reference=$2 AND b.version=$3`, f.session.DeviceID, f.request.Reference, f.request.Version).Scan(&hasRaw, &hasWrapped, &hasUse)
	if err != nil || hasRaw != raw || hasWrapped != wrapped || hasUse != used {
		t.Fatal("unexpected key retention or usage evidence", err)
	}
}

func (f *brokerFixture) checkCredentialStatus(t *testing.T, consume bool, want int) {
	t.Helper()
	if status := f.call(t, consume).Code; status != want {
		t.Fatalf("credential response %d, want %d", status, want)
	}
}

func TestSQLBrokerProviderLossClosesIssuedKeyWithoutRenewal(t *testing.T) {
	for _, tc := range []struct {
		code, reason string
	}{
		{"ownership_mismatch", "provider_ownership"},
		{"account_mismatch", "provider_ownership"},
		{"access_denied", "provider_access_denied"},
		{"not_found", "provider_absent"},
		{"resource_mismatch", "resource_mismatch"},
		{"resource_denied", "resource_mismatch"},
	} {
		t.Run(tc.code, func(t *testing.T) {
			f, m := issuedBrokerForCleanup(t)
			f.checkCredentialStatus(t, false, 200)
			f.checkBrokerCopies(t, true, true, false)
			account := f.provider.scope.Account
			wantInspects := 0
			switch tc.code {
			case "resource_denied":
				resolver := brokerResolverFunc(func(context.Context, BrokerScope) (BrokerProvider, func(), error) {
					return nil, nil, ErrDenied
				})
				if err := f.worker.RunOverlayBrokerOnce(t.Context(), resolver, f.clock); err != nil {
					t.Fatal(err)
				}
				f.clock = f.clock.Add(6 * time.Second)
			case "resource_mismatch":
				f.provider.scope.Account = "foreign"
				f.run(t)
			default:
				wantInspects = 1
				f.provider.errorAll = &netbirdapi.Error{Code: tc.code}
				f.run(t)
			}
			var reason string
			err := fixtureOwner.QueryRow(`SELECT error_code FROM identity_overlay_broker
 WHERE device=$1 AND reference=$2 AND version=$3`, f.session.DeviceID, f.request.Reference, f.request.Version).Scan(&reason)
			if err != nil || reason != tc.reason || f.state(t) != "disabled" || f.provider.inspect != wantInspects {
				t.Fatal("provider loss did not close the issued key at the expected step", err)
			}
			// The original operation cannot fetch even before the publisher erases its copy.
			f.checkBrokerCopies(t, false, true, false)
			f.checkCredentialStatus(t, false, 409)
			if err := m.Schedule(t.Context(), f.clock); err != nil {
				t.Fatal(err)
			}
			f.checkBrokerCopies(t, false, false, false)
			f.checkCredentialStatus(t, false, 409)
			original := f.request.OperationID
			f.request.OperationID = random()
			f.checkCredentialStatus(t, true, 409)
			f.request.OperationID = original
			f.checkCredentialStatus(t, true, 200)
			f.checkCredentialStatus(t, true, 200)

			// A returning provider may expose a different operation under the same ID.
			f.provider.scope.Account = account
			f.provider.errorAll = nil
			f.provider.key.Name = "syn443-" + random()
			f.run(t)
			// Even a policy refresh past the setup deadline cannot assume non-use.
			f.clock = f.now.Add(6 * time.Minute)
			p := f.publisher()
			p.Brokers = m
			if err := p.publish(t.Context(), f.session.DeviceID, f.clock); err != nil {
				t.Fatal(err)
			}
			f.run(t)
			head := currentBrokerHead(t, m, f.request.Namespace)
			if f.state(t) != "disabled" || head.reference != f.request.Reference || head.version != f.request.Version ||
				f.provider.create != 1 || f.provider.find != 0 || f.provider.disable != 0 || f.provider.remove != 0 || f.provider.removePeer != 0 {
				t.Fatal("provider loss renewed the credential or mutated unowned provider state")
			}
			f.checkBrokerCopies(t, false, false, false)
		})
	}
}

func TestSQLBrokerTransientInspectionKeepsSameIssuedCredential(t *testing.T) {
	for _, code := range []string{"provider_unavailable", "rate_limited"} {
		t.Run(code, func(t *testing.T) {
			f, m := issuedBrokerForCleanup(t)
			fetch := func() string {
				t.Helper()
				r := f.call(t, false)
				var reply OverlayReply
				if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &reply) != nil || reply.Envelope == "" || reply.Consumed {
					t.Fatal("expected the issued credential")
				}
				return reply.Envelope
			}
			original := fetch()
			f.provider.errorAll = &netbirdapi.Error{Code: code}
			f.run(t)
			if err := m.Schedule(t.Context(), f.clock); err != nil {
				t.Fatal(err)
			}
			f.checkBrokerCopies(t, true, true, false)
			if f.state(t) != "issued" || fetch() != original {
				t.Fatal("transient inspection failure changed the credential")
			}
			f.provider.errorAll = nil
			f.run(t)
			if f.state(t) != "issued" || fetch() != original || f.provider.inspect != 2 ||
				f.provider.create != 1 || f.provider.find != 0 || f.provider.disable != 0 || f.provider.remove != 0 || f.provider.removePeer != 0 {
				t.Fatal("inspection recovery changed the existing grant or provider state")
			}
			f.checkCredentialStatus(t, true, 200)
			if err := m.Schedule(t.Context(), f.clock); err != nil {
				t.Fatal(err)
			}
			f.checkBrokerCopies(t, false, false, false)
			f.checkCredentialStatus(t, false, 409)
		})
	}
}

func TestSQLBrokerObservedUseSurvivesLostDisableAndRegressingCounter(t *testing.T) {
	f, m := issuedBrokerForCleanup(t)
	f.checkCredentialStatus(t, false, 200)
	f.checkBrokerCopies(t, true, true, false)
	f.provider.key.UsedTimes = 1
	f.provider.beforeDisable = func() {
		// Simulate a failed mutation after a successful ownership-checked read.
		// Another connection must already see use and reject the wrapped copy.
		f.checkBrokerCopies(t, false, true, true)
		f.checkCredentialStatus(t, false, 409)
		f.store.OverlayBrokerPending = false
		f.checkCredentialStatus(t, false, 409)
		f.store.OverlayBrokerPending = true
		f.provider.errorAll = &netbirdapi.Error{Code: "transport_unavailable", OutcomeUnknown: true}
	}
	f.run(t)
	f.provider.beforeDisable = nil
	f.provider.errorAll = nil
	f.provider.key.UsedTimes = 0
	f.run(t)
	if f.state(t) != "disabled" || f.provider.remove != 0 || f.provider.removePeer != 0 {
		t.Fatal("counter regression authorized cleanup or renewal")
	}
	if err := m.Schedule(t.Context(), f.clock); err != nil {
		t.Fatal(err)
	}
	f.checkBrokerCopies(t, false, false, true)
	f.checkCredentialStatus(t, false, 409)
	original := f.request.OperationID
	f.request.OperationID = random()
	f.checkCredentialStatus(t, true, 409)
	f.request.OperationID = original
	f.checkCredentialStatus(t, true, 200)
	f.checkCredentialStatus(t, true, 200)
	f.provider.key.UsedTimes = 1
	f.run(t)
	f.run(t)
	if f.state(t) != "established" || f.provider.create != 1 || f.provider.remove != 1 || f.provider.removePeer != 0 {
		t.Fatal("late ACK changed peer authority")
	}
}

func TestSQLBrokerErasesClosedSetupCopiesWithoutProviderOrPhone(t *testing.T) {
	for _, reason := range []string{"deadline", "withdrawal", "retirement", "abandonment"} {
		t.Run(reason, func(t *testing.T) {
			f, m := issuedBrokerForCleanup(t)
			switch reason {
			case "deadline":
				f.clock = time.UnixMilli(f.scope.DeadlineMs - 1)
				if err := m.Schedule(t.Context(), f.clock); err != nil {
					t.Fatal(err)
				}
				f.checkBrokerCopies(t, true, true, false)
				f.clock = f.clock.Add(time.Millisecond)
				f.now = f.clock
			case "withdrawal":
				f.withdrawKey(t)
			case "retirement":
				f.retire(t)
			case "abandonment":
				// An authorized client can abandon a grant before first fetch.
				f.checkCredentialStatus(t, true, 200)
			}
			for range 2 {
				if err := m.Schedule(t.Context(), f.clock); err != nil {
					t.Fatal(err)
				}
				f.checkBrokerCopies(t, false, false, false)
			}
			f.checkCredentialStatus(t, false, 409)
			if f.provider.disable != 0 || f.provider.remove != 0 || f.provider.removePeer != 0 {
				t.Fatal("publisher impersonated provider cleanup")
			}
			f.run(t)
			f.run(t)
			want := "cleared"
			if reason == "retirement" {
				want = "retired"
			}
			if f.state(t) != want || f.provider.create != 1 || f.provider.disable != 1 || f.provider.remove != 1 || f.provider.removePeer != 0 {
				t.Fatal("unused cleanup affected peer authority")
			}
		})
	}
}

func TestSQLBrokerCleanupSkipsBusyGrantAndPreventsLateSecretRestore(t *testing.T) {
	f, m := issuedBrokerForCleanup(t)
	f.withdrawKey(t)
	if _, err := fixtureBroker.Exec(`UPDATE identity_overlay_broker SET secret=decode('01','hex')
 WHERE device=$1 AND reference=$2 AND version=$3`, f.session.DeviceID, f.request.Reference, f.request.Version); err != nil {
		t.Fatal(err)
	}
	f.checkBrokerCopies(t, false, true, false)
	tx, err := fixtureOwner.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	var locked bool
	if err = tx.QueryRow(`SELECT true FROM identity_overlay_grants
 WHERE device=$1 AND reference=$2 AND version=$3 FOR UPDATE`, f.session.DeviceID, f.request.Reference, f.request.Version).Scan(&locked); err != nil || !locked {
		t.Fatal("lock addressed grant", err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	if err = m.Schedule(ctx, f.clock); err != nil {
		t.Fatal("publisher waited for the busy grant", err)
	}
	f.checkBrokerCopies(t, false, true, false)
	if err = tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if err = m.Schedule(t.Context(), f.clock); err != nil {
		t.Fatal(err)
	}
	f.checkBrokerCopies(t, false, false, false)
}

func TestSQLBrokerSaturatedCounterOnlyPermitsCleanup(t *testing.T) {
	for _, scenario := range []string{"expired", "withdrawn", "queued", "queued-retirement"} {
		t.Run(scenario, func(t *testing.T) {
			f := newBrokerFixture(t)
			f.reserve(t)
			queued := scenario == "queued" || scenario == "queued-retirement"
			if !queued {
				f.run(t)
			}
			if _, err := fixtureOwner.Exec(`UPDATE identity_overlay_broker SET attempts=10000 WHERE device=$1`, f.session.DeviceID); err != nil {
				t.Fatal(err)
			}
			// Saturation alone must never authorize dispatch or inspection.
			f.run(t)
			want, creates := "issued", 1
			if queued {
				want, creates = "queued", 0
			}
			if f.state(t) != want || f.provider.create != creates || f.provider.inspect != 0 || f.provider.disable != 0 {
				t.Fatal("attempt cap reopened normal work")
			}
			switch scenario {
			case "withdrawn":
				f.withdrawKey(t)
			case "queued-retirement":
				f.retire(t)
			default:
				f.clock = f.now.Add(6 * time.Minute)
			}
			f.run(t)
			f.run(t)
			want = "cleared"
			if scenario == "queued-retirement" {
				want = "retired"
			}
			var erased bool
			err := fixtureOwner.QueryRow(`SELECT secret IS NULL AND attempts=10000 AND lease='' AND lease_until_ms=0
 FROM identity_overlay_broker WHERE device=$1`, f.session.DeviceID).Scan(&erased)
			if err != nil || !erased || f.state(t) != want || f.provider.create != creates || f.provider.disable != creates || f.provider.remove != creates || f.provider.removePeer != 0 {
				t.Fatal("saturated cleanup changed ownership, repeated a POST, or left an active key", err)
			}
		})
	}
}

func TestSQLBrokerClearedRetirementHonorsLeaseAndPeerEvidence(t *testing.T) {
	for _, scenario := range []string{"attempt-cap", "used", "peer-receipt"} {
		t.Run(scenario, func(t *testing.T) {
			f := newBrokerFixture(t)
			f.reserve(t)
			f.run(t)
			f.clock = f.now.Add(6 * time.Minute)
			f.run(t)
			f.run(t)
			if f.state(t) != "cleared" {
				t.Fatal("fixture did not clear the unused provider key")
			}
			f.retire(t)
			until := f.clock.Add(time.Second)
			// Exercise legacy stuck leases, the old retry cap, and inconsistent
			// history. Any indication of registration must exclude local retirement.
			if _, err := fixtureOwner.Exec(`UPDATE identity_overlay_broker SET
 lease='previous-worker',lease_until_ms=$1,attempts=CASE WHEN $2='attempt-cap' THEN 10000 ELSE attempts END,
 provider_used=CASE WHEN $2='used' THEN 1 ELSE 0 END,
 peer_evidence=CASE WHEN $2='peer-receipt' THEN decode('01','hex') ELSE NULL END
 WHERE device=$3`, until.UnixMilli(), scenario, f.session.DeviceID); err != nil {
				t.Fatal(err)
			}
			resolver := brokerResolverFunc(func(context.Context, BrokerScope) (BrokerProvider, func(), error) {
				t.Fatal("cleared retirement touched provider authority")
				return nil, nil, ErrDenied
			})
			for _, when := range []time.Time{until.Add(-time.Millisecond), until, until.Add(time.Minute)} {
				if err := f.worker.RunOverlayBrokerOnce(t.Context(), resolver, when); err != nil {
					t.Fatal(err)
				}
				want := "cleared"
				if scenario == "attempt-cap" && !when.Before(until) {
					want = "retired"
				}
				if f.state(t) != want {
					t.Fatal("retirement ignored the lease, attempt cap or ownership evidence")
				}
			}
		})
	}
}

func TestSQLBrokerEarlyACKPreservesUseBeforeFailedDisable(t *testing.T) {
	f, m := issuedBrokerForCleanup(t)
	f.checkCredentialStatus(t, false, 200)
	f.checkCredentialStatus(t, true, 200)
	if err := m.Schedule(t.Context(), f.clock); err != nil {
		t.Fatal(err)
	}
	f.checkBrokerCopies(t, false, false, false)
	f.provider.key.UsedTimes = 1
	f.provider.beforeDisable = func() {
		// This is the adapter's own pre-PUT read. A prompt phone ACK
		// bypassed the normal inspection entirely.
		f.checkBrokerCopies(t, false, false, true)
		f.provider.errorAll = &netbirdapi.Error{Code: "transport_unavailable", OutcomeUnknown: true}
	}
	f.run(t)
	f.provider.beforeDisable, f.provider.errorAll = nil, nil
	f.provider.key.UsedTimes = 0
	f.run(t)
	if f.state(t) != "disabled" || f.provider.inspect != 0 || f.provider.disable != 1 || f.provider.remove != 0 {
		t.Fatal("regressing metadata allowed mutation or renewal after a fast ACK")
	}
	f.checkBrokerCopies(t, false, false, true)
	f.provider.key.UsedTimes = 1
	f.run(t)
	f.run(t)
	if f.state(t) != "established" || f.provider.create != 1 || f.provider.remove != 1 || f.provider.removePeer != 0 {
		t.Fatal("lost reply changed registration authority")
	}
	f.retire(t)
	f.run(t)
	if f.state(t) != "retired" || f.provider.removePeer != 1 {
		t.Fatal("registered peer bypassed ownership-checked deletion")
	}
}

func TestSQLBrokerObservationRejectsForeignKeyOrLostLeaseBeforeMutation(t *testing.T) {
	f := newBrokerFixture(t)
	f.reserve(t)
	f.run(t)
	f.withdrawKey(t)
	f.provider.key.UsedTimes = 1
	for _, leaseLost := range []bool{false, true} {
		resolver := brokerResolverFunc(func(context.Context, BrokerScope) (BrokerProvider, func(), error) {
			if leaseLost {
				if _, err := fixtureOwner.Exec(`UPDATE identity_overlay_broker SET lease='successor' WHERE device=$1`, f.session.DeviceID); err != nil {
					t.Fatal(err)
				}
				f.provider.key.Groups = []string{"group-a"}
			} else {
				f.provider.key.Groups = []string{"foreign"}
			}
			return f.provider, nil, nil
		})
		err := f.worker.RunOverlayBrokerOnce(t.Context(), resolver, f.clock)
		if leaseLost && !errors.Is(err, ErrConflict) || !leaseLost && err != nil {
			t.Fatal("unexpected observation result", err)
		}
		var safe bool
		if err := fixtureOwner.QueryRow(`SELECT provider_used=0 AND state='disabled' AND
 lease=$1 AND peer_evidence IS NULL FROM identity_overlay_broker WHERE device=$2`,
			map[bool]string{true: "successor"}[leaseLost], f.session.DeviceID).Scan(&safe); err != nil || !safe || f.provider.disable != 0 || f.provider.remove != 0 {
			t.Fatal("stale lease or foreign identity changed usage or provider state", err)
		}
		f.clock = f.clock.Add(6 * time.Second)
	}
}
