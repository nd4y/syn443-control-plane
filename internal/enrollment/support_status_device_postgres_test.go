//go:build postgres

package enrollment

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
)

type statusDeviceFixtureBackend struct {
	offer  func(context.Context, *sql.Tx, DeviceAuthority, time.Time) (*supportStatusDeviceOffer, error)
	result func(context.Context, *sql.Tx, DeviceAuthority, supportstatus.Result, []byte, time.Time) (supportStatusDeviceReceipt, error)
}

func (b statusDeviceFixtureBackend) Offer(c context.Context, tx *sql.Tx, a DeviceAuthority, n time.Time) (*supportStatusDeviceOffer, error) {
	return b.offer(c, tx, a, n)
}
func (b statusDeviceFixtureBackend) Result(c context.Context, tx *sql.Tx, a DeviceAuthority, r supportstatus.Result, raw []byte, n time.Time) (supportStatusDeviceReceipt, error) {
	return b.result(c, tx, a, r, raw, n)
}
func statusDeviceEffect(t *testing.T, ctx context.Context, tx *sql.Tx, a DeviceAuthority) string {
	t.Helper()
	if tx == nil {
		t.Fatal("missing current transaction")
	}
	if _, ok := ctx.Deadline(); !ok {
		t.Fatal("unbounded device transaction")
	}
	var role string
	if err := tx.QueryRowContext(ctx, `SELECT current_user`).Scan(&role); err != nil || role != "syn443_identity_api" {
		t.Fatal("backend escaped restricted API role")
	}
	if _, err := tx.ExecContext(ctx, `UPDATE identity_devices SET active=active WHERE id=$1`, a.Binding.Device); err != nil {
		t.Fatal("fixture effect")
	}
	var transaction string
	if err := tx.QueryRowContext(ctx, `SELECT txid_current()::text`).Scan(&transaction); err != nil {
		t.Fatal("fixture transaction identity")
	}
	return transaction
}
func statusDeviceVersion(t *testing.T, f *fixture, device string) string {
	t.Helper()
	var value string
	if err := f.store.DB.QueryRow(`SELECT xmin::text FROM identity_devices WHERE id=$1`, device).Scan(&value); err != nil {
		t.Fatal("fixture effect version")
	}
	return value
}
func statusDeviceOffer(t *testing.T, f *fixture, a DeviceAuthority, mutate func(*supportstatus.Command)) *supportStatusDeviceOffer {
	t.Helper()
	c := supportstatus.Command{SchemaVersion: 1, Action: supportstatus.Action, CommandID: random(), TargetDevice: a.Binding.Device,
		KeyThumbprint: a.Binding.Jkt, AuthorizationBinding: identity.Hash([]byte(a.Binding.Jkt + "\x00" + a.GrantHash)),
		RequestedAtMs: f.now.UnixMilli(), ExpiresAtMs: f.now.Add(5 * time.Minute).UnixMilli()}
	if mutate != nil {
		mutate(&c)
	}
	config := key(t)
	roots := map[string]*ecdsa.PublicKey{"fixture-config": &config.PublicKey}
	requester := random()
	issued := f.now
	if c.ExpiresAtMs <= issued.UnixMilli() {
		issued = time.UnixMilli(c.ExpiresAtMs - 1000)
	}
	approval, err := policy.IssueSupportStatusApproval(c, requester, "fixture-config", config, a.AccountUntilMs, issued)
	if err != nil {
		t.Fatal("synthetic support approval")
	}
	permit, err := policy.IssueSupportStatusPermit(c, requester, approval, roots, "fixture-root", f.key, a.AccountUntilMs, issued)
	if err != nil {
		t.Fatal("synthetic support permit")
	}
	return &supportStatusDeviceOffer{Command: c, Permit: permit, UntilMs: a.AccountUntilMs}
}
func statusDeviceBody(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal("synthetic JSON")
	}
	return raw
}
func statusDeviceRequest(f *fixture, path, token, proof string, body []byte, headers func(http.Header)) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, f.origin+path, bytes.NewReader(body))
	r.RemoteAddr = "127.0.0.1:12345"
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Authorization", "DPoP "+token)
	r.Header.Set("DPoP", proof)
	if headers != nil {
		headers(r.Header)
	}
	w := httptest.NewRecorder()
	f.api.ServeHTTP(w, r)
	return w
}

func TestSupportStatusDeviceOfferIsPrivateByDefaultAndUsesTheProofTransaction(t *testing.T) {
	f := newFixture(t, 1)
	k := key(t)
	session, _, _ := f.register(t, k)
	body := []byte(`{}`)
	expect(t, f.call(t, k, "POST", supportStatusOfferPath, session.AccessToken, session.Nonce, body), 404)
	var transaction string
	calls := 0
	f.api.supportStatus = statusDeviceFixtureBackend{offer: func(ctx context.Context, tx *sql.Tx, a DeviceAuthority, now time.Time) (*supportStatusDeviceOffer, error) {
		calls++
		if a.Binding.Device != session.DeviceID || a.Binding.Jkt == "" || a.GrantHash == "" || a.AccountUntilMs != f.grant.Until*1000 ||
			a.Issuer != f.grant.Issuer || a.Subject != f.grant.Subject || now.Before(f.now) {
			t.Fatal("foreign current authority")
		}
		transaction = statusDeviceEffect(t, ctx, tx, a)
		return nil, nil
	}}
	proof := signed(t, k, "POST", f.origin+supportStatusOfferPath, session.AccessToken, session.Nonce, body, f.now)
	r := f.rawCall("POST", supportStatusOfferPath, session.AccessToken, proof, body)
	expect(t, r, 204)
	if r.Body.Len() != 0 || r.Header().Get("Content-Type") != "" || r.Header().Get("Cache-Control") != "no-store" || r.Header().Get("Date") == "" {
		t.Fatal("nonempty or cacheable empty offer")
	}
	if transaction != statusDeviceVersion(t, f, session.DeviceID) {
		t.Fatal("effect committed outside proof transaction")
	}
	expect(t, f.rawCall("POST", supportStatusOfferPath, session.AccessToken, proof, body), 401)
	expect(t, f.call(t, k, "POST", supportStatusOfferPath, session.AccessToken, "wrong-nonce", body), 401)
	if calls != 1 {
		t.Fatal("replay or nonce reached backend")
	}
}

func TestSupportStatusDeviceOfferChecksSignedCurrentBindingsBeforeDeliveryCommit(t *testing.T) {
	for _, kind := range []string{"valid", "device", "key", "grant", "signature", "foreign_root", "expired", "grant_deadline", "error"} {
		t.Run(kind, func(t *testing.T) {
			f := newFixture(t, 1)
			k := key(t)
			session, _, _ := f.register(t, k)
			before := statusDeviceVersion(t, f, session.DeviceID)
			var effect string
			f.api.supportStatus = statusDeviceFixtureBackend{offer: func(ctx context.Context, tx *sql.Tx, a DeviceAuthority, now time.Time) (*supportStatusDeviceOffer, error) {
				effect = statusDeviceEffect(t, ctx, tx, a)
				if kind == "error" {
					return nil, ErrUnavailable
				}
				if kind == "foreign_root" {
					f.key = key(t)
				}
				offer := statusDeviceOffer(t, f, a, func(c *supportstatus.Command) {
					switch kind {
					case "device":
						c.TargetDevice = random()
					case "key":
						c.KeyThumbprint = random()
					case "grant":
						c.AuthorizationBinding = random()
					case "expired":
						c.RequestedAtMs = f.now.Add(-time.Minute).UnixMilli() - 1
						c.ExpiresAtMs = f.now.UnixMilli() - 1
					}
				})
				if kind == "signature" {
					offer.Permit += "x"
				}
				if kind == "grant_deadline" {
					offer.UntilMs = now.UnixMilli() + 5
					time.Sleep(20 * time.Millisecond)
				}
				return offer, nil
			}}
			r := f.call(t, k, "POST", supportStatusOfferPath, session.AccessToken, session.Nonce, []byte(`{}`))
			if kind != "valid" {
				want := 403
				if kind == "error" {
					want = 503
				}
				expect(t, r, want)
				if statusDeviceVersion(t, f, session.DeviceID) != before {
					t.Fatal("invalid offer committed effect")
				}
				return
			}
			expect(t, r, 200)
			if r.Body.Len() > 4096 || !json.Valid(r.Body.Bytes()) || r.Header().Get("Content-Type") != "application/json" {
				t.Fatal("unbounded offer reply")
			}
			canonical, err := policy.Canonical(r.Body.Bytes())
			if err != nil || !bytes.Equal(canonical, r.Body.Bytes()) {
				t.Fatal("noncanonical offer reply")
			}
			var offer supportStatusDeviceOffer
			if identity.Decode(r.Body.Bytes(), &offer, true) != nil {
				t.Fatal("offer shape")
			}
			if _, err = policy.VerifySupportStatusPermit(offer.Permit, offer.Command, f.api.Roots, f.now); err != nil || offer.Command.TargetDevice != session.DeviceID {
				t.Fatal("unverified delivered permit")
			}
			if strings.Contains(fmt.Sprintf("%v/%#v", offer, offer), offer.Permit) {
				t.Fatal("offer diagnostic leaked permit")
			}
			if effect != statusDeviceVersion(t, f, session.DeviceID) {
				t.Fatal("delivery and effect did not commit together")
			}
		})
	}
}

func TestSupportStatusDeviceHeadersBodiesAndExactProofBytesCannotReachBackend(t *testing.T) {
	f := newFixture(t, 1)
	k := key(t)
	session, _, _ := f.register(t, k)
	calls := 0
	f.api.supportStatus = statusDeviceFixtureBackend{offer: func(context.Context, *sql.Tx, DeviceAuthority, time.Time) (*supportStatusDeviceOffer, error) {
		calls++
		return nil, nil
	}}
	for _, body := range [][]byte{nil, []byte(`null`), []byte(`[]`), []byte(`{} {}`), []byte(`{"x":1}`), []byte(`{"x":1,"x":2}`)} {
		expect(t, f.call(t, k, "POST", supportStatusOfferPath, session.AccessToken, session.Nonce, body), 400)
	}
	for _, body := range [][]byte{[]byte(`{}`), []byte(`null`), []byte(`{"schemaVersion":1}`)} {
		expect(t, f.call(t, k, "POST", supportStatusResultPath, session.AccessToken, session.Nonce, body), 400)
	}
	body := []byte(`{}`)
	for _, headers := range []func(http.Header){func(h http.Header) { h.Set("Origin", "") }, func(h http.Header) { h.Add("Content-Type", "application/json") }, func(h http.Header) { h.Set("Content-Type", "application/json; charset=utf-8") }} {
		proof := signed(t, k, "POST", f.origin+supportStatusOfferPath, session.AccessToken, session.Nonce, body, f.now)
		expect(t, statusDeviceRequest(f, supportStatusOfferPath, session.AccessToken, proof, body, headers), 400)
	}
	expect(t, f.call(t, k, "POST", supportStatusOfferPath, session.AccessToken, session.Nonce, []byte(strings.Repeat(" ", 1025))), 413)
	for _, item := range []struct {
		method, path string
		raw          []byte
	}{{"POST", supportStatusOfferPath, []byte(`{ }`)}, {"GET", supportStatusOfferPath, body}, {"POST", supportStatusResultPath, body}} {
		proof := signed(t, k, item.method, f.origin+item.path, session.AccessToken, session.Nonce, body, f.now)
		expect(t, f.rawCall("POST", supportStatusOfferPath, session.AccessToken, proof, item.raw), 401)
	}
	expect(t, f.call(t, key(t), "POST", supportStatusOfferPath, session.AccessToken, session.Nonce, body), 403)
	if calls != 0 {
		t.Fatal("invalid transport reached backend")
	}
	limit := []byte(`{}` + strings.Repeat(" ", 1022))
	expect(t, f.call(t, k, "POST", supportStatusOfferPath, session.AccessToken, session.Nonce, limit), 204)
	if calls != 1 {
		t.Fatal("bounded empty object not accepted")
	}
}

func TestSupportStatusDeviceResultRequiresBackendPermitAndCorrelatedHistoricalReceipt(t *testing.T) {
	f := newFixture(t, 1)
	k := key(t)
	session, _, _ := f.register(t, k)
	var offer *supportStatusDeviceOffer
	var prior supportstatus.Receipt
	var firstRaw, lastRaw []byte
	f.api.supportStatus = statusDeviceFixtureBackend{
		offer: func(ctx context.Context, tx *sql.Tx, a DeviceAuthority, _ time.Time) (*supportStatusDeviceOffer, error) {
			offer = statusDeviceOffer(t, f, a, nil)
			return offer, nil
		},
		result: func(ctx context.Context, tx *sql.Tx, a DeviceAuthority, input supportstatus.Result, raw []byte, now time.Time) (supportStatusDeviceReceipt, error) {
			statusDeviceEffect(t, ctx, tx, a)
			lastRaw = append([]byte(nil), raw...)
			if offer.Command.AuthorizationBinding != identity.Hash([]byte(a.Binding.Jkt+"\x00"+a.GrantHash)) {
				return supportStatusDeviceReceipt{}, ErrDenied
			}
			hash, _ := supportstatus.ResultHash(input)
			if prior.State == "completed" {
				if prior.ResultHash != hash || !bytes.Equal(firstRaw, raw) {
					return supportStatusDeviceReceipt{}, supportstatus.ErrConflict
				}
				return supportStatusDeviceReceipt{Receipt: prior, UntilMs: a.AccountUntilMs}, nil
			}
			permit, err := policy.VerifySupportStatusPermit(offer.Permit, offer.Command, f.api.Roots, now)
			if err != nil || supportstatus.ValidateResultForCommand(input, permit, offer.Command, identity.Hash([]byte(offer.Permit)), now.UnixMilli()) != nil {
				return supportStatusDeviceReceipt{}, ErrDenied
			}
			prior = supportstatus.Receipt{SchemaVersion: 1, CommandID: input.CommandID, RequestHash: input.RequestHash, State: "completed", ResultHash: hash, AcceptedAtMs: now.UnixMilli()}
			firstRaw = append([]byte(nil), raw...)
			return supportStatusDeviceReceipt{Receipt: prior, UntilMs: min(a.AccountUntilMs, permit.ExpiresAtMs)}, nil
		},
	}
	expect(t, f.call(t, k, "POST", supportStatusOfferPath, session.AccessToken, session.Nonce, []byte(`{}`)), 200)
	hash, _ := supportstatus.RequestHash(offer.Command)
	input := supportstatus.Result{SchemaVersion: 1, Action: supportstatus.Action, CommandID: offer.Command.CommandID, RequestHash: hash, PermitHash: identity.Hash([]byte(offer.Permit)),
		CapturedAfterMs: f.now.UnixMilli(), CapturedBeforeMs: f.now.UnixMilli(), Snapshot: supportstatus.Snapshot{Build: 1, Phase: "off", EngineKnown: true, Network: "none"}}
	foreign := input
	foreign.PermitHash = random()
	before := statusDeviceVersion(t, f, session.DeviceID)
	expect(t, f.call(t, k, "POST", supportStatusResultPath, session.AccessToken, session.Nonce, statusDeviceBody(t, foreign)), 403)
	if before != statusDeviceVersion(t, f, session.DeviceID) {
		t.Fatal("foreign permit committed effect")
	}
	body := append([]byte(" \n"), statusDeviceBody(t, input)...)
	r := f.call(t, k, "POST", supportStatusResultPath, session.AccessToken, session.Nonce, body)
	expect(t, r, 200)
	first := append([]byte(nil), r.Body.Bytes()...)
	if !bytes.Equal(body, lastRaw) {
		t.Fatal("exact proof-bound raw result was replaced")
	}
	if strings.Contains(fmt.Sprintf("%v/%#v", supportStatusDeviceReceipt{Receipt: prior}, supportStatusDeviceReceipt{Receipt: prior}), prior.ResultHash) {
		t.Fatal("receipt diagnostic leaked correlation")
	}
	if len(first) > 1024 {
		t.Fatal("unbounded receipt")
	}
	canonical, err := policy.Canonical(first)
	if err != nil || !bytes.Equal(canonical, first) {
		t.Fatal("noncanonical receipt")
	}
	f.now = f.now.Add(301 * time.Second)
	f.api.Clock = func() time.Time { return f.now }
	r = f.call(t, k, "POST", supportStatusResultPath, session.AccessToken, session.Nonce, body)
	expect(t, r, 200)
	if !bytes.Equal(first, r.Body.Bytes()) {
		t.Fatal("historical exact retry changed receipt")
	}
	before = statusDeviceVersion(t, f, session.DeviceID)
	expect(t, f.call(t, k, "POST", supportStatusResultPath, session.AccessToken, session.Nonce, statusDeviceBody(t, input)), 409)
	if before != statusDeviceVersion(t, f, session.DeviceID) {
		t.Fatal("different-byte retry committed effect")
	}
	changed := input
	changed.Snapshot.Network = "wifi"
	before = statusDeviceVersion(t, f, session.DeviceID)
	expect(t, f.call(t, k, "POST", supportStatusResultPath, session.AccessToken, session.Nonce, statusDeviceBody(t, changed)), 409)
	if before != statusDeviceVersion(t, f, session.DeviceID) {
		t.Fatal("conflicting retry committed effect")
	}
}

func TestSupportStatusDeviceExpiryAndInvalidBackendReplyRollBackAllEffects(t *testing.T) {
	for _, kind := range []string{"deadline", "receipt", "capture_lower", "capture_age", "capture_future", "raw_mutation", "disabled", "session"} {
		t.Run(kind, func(t *testing.T) {
			f := newFixture(t, 1)
			k := key(t)
			session, _, _ := f.register(t, k)
			before := statusDeviceVersion(t, f, session.DeviceID)
			calls := 0
			f.api.supportStatus = statusDeviceFixtureBackend{result: func(ctx context.Context, tx *sql.Tx, a DeviceAuthority, input supportstatus.Result, raw []byte, now time.Time) (supportStatusDeviceReceipt, error) {
				calls++
				statusDeviceEffect(t, ctx, tx, a)
				hash, _ := supportstatus.ResultHash(input)
				receipt := supportstatus.Receipt{SchemaVersion: 1, CommandID: input.CommandID, RequestHash: input.RequestHash, State: "completed", ResultHash: hash, AcceptedAtMs: now.UnixMilli()}
				until := a.AccountUntilMs
				if kind == "deadline" {
					until = now.UnixMilli() + 5
					time.Sleep(20 * time.Millisecond)
				}
				if kind == "receipt" {
					receipt.ResultHash = random()
				}
				if kind == "capture_lower" {
					receipt.AcceptedAtMs = input.CapturedAfterMs - 1
				}
				if kind == "raw_mutation" {
					raw[0] ^= 1
				}
				return supportStatusDeviceReceipt{Receipt: receipt, UntilMs: until}, nil
			}}
			input := supportstatus.Result{SchemaVersion: 1, Action: supportstatus.Action, CommandID: random(), RequestHash: random(), PermitHash: random(), CapturedAfterMs: f.now.UnixMilli(), CapturedBeforeMs: f.now.UnixMilli(), Snapshot: supportstatus.Snapshot{Build: 1, Phase: "off", EngineKnown: true, Network: "none"}}
			if kind == "capture_age" {
				input.CapturedAfterMs -= 120_001
				input.CapturedBeforeMs = input.CapturedAfterMs
			}
			if kind == "capture_future" {
				input.CapturedBeforeMs += 50_000
			}
			if kind == "disabled" {
				if _, err := fixtureOwner.Exec(`UPDATE identity_accounts SET enabled=false WHERE owner=$1`, Owner(f.grant.Issuer, f.grant.Subject)); err != nil {
					t.Fatal("fixture disable")
				}
			}
			if kind == "session" {
				f.now = f.now.Add(601 * time.Second)
				f.api.Clock = func() time.Time { return f.now }
			}
			r := f.call(t, k, "POST", supportStatusResultPath, session.AccessToken, session.Nonce, statusDeviceBody(t, input))
			want := 403
			if kind == "receipt" || strings.HasPrefix(kind, "capture_") || kind == "raw_mutation" {
				want = 503
			}
			expect(t, r, want)
			if before != statusDeviceVersion(t, f, session.DeviceID) {
				t.Fatal("rejected result committed effect")
			}
			if (kind == "disabled" || kind == "session") && calls != 0 {
				t.Fatal("retired authority reached backend")
			}
		})
	}
}
