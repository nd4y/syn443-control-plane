//go:build postgres

package enrollment

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
)

type reconnectDeviceFixtureBackend struct {
	offer  func(context.Context, *sql.Tx, DeviceAuthority, time.Time) (*supportReconnectDeviceOffer, error)
	result func(context.Context, *sql.Tx, DeviceAuthority, supportstatus.ReconnectResult, []byte, time.Time) (supportReconnectDeviceReceipt, error)
}

func (b reconnectDeviceFixtureBackend) Offer(c context.Context, tx *sql.Tx, a DeviceAuthority, n time.Time) (*supportReconnectDeviceOffer, error) {
	return b.offer(c, tx, a, n)
}
func (b reconnectDeviceFixtureBackend) Result(c context.Context, tx *sql.Tx, a DeviceAuthority, r supportstatus.ReconnectResult, raw []byte, n time.Time) (supportReconnectDeviceReceipt, error) {
	return b.result(c, tx, a, r, raw, n)
}
func reconnectDeviceOffer(t *testing.T, f *fixture, a DeviceAuthority, mutate func(*supportstatus.ReconnectCommand), until int64) *supportReconnectDeviceOffer {
	t.Helper()
	c := supportstatus.ReconnectCommand{SchemaVersion: 1, Action: supportstatus.ReconnectAction, CommandID: random(), TargetDevice: a.Binding.Device,
		KeyThumbprint: a.Binding.Jkt, AuthorizationBinding: identity.Hash([]byte(a.Binding.Jkt + "\x00" + a.GrantHash)), SecurityEpoch: 7, RevocationFloor: 2,
		RequestedAtMs: f.now.UnixMilli(), ExpiresAtMs: f.now.Add(5 * time.Minute).UnixMilli()}
	if mutate != nil {
		mutate(&c)
	}
	if until == 0 {
		until = a.AccountUntilMs
	}
	live := supportstatus.ReconnectBinding{TargetDevice: c.TargetDevice, KeyThumbprint: c.KeyThumbprint, AuthorizationBinding: c.AuthorizationBinding, SecurityEpoch: c.SecurityEpoch, RevocationFloor: c.RevocationFloor, UntilMs: until}
	operator := supportstatus.ReconnectOperatorBinding{RequesterHash: random(), GrantIncarnation: 3, UntilMs: until}
	config := key(t)
	roots := map[string]*ecdsa.PublicKey{"fixture-config": &config.PublicKey}
	at := f.now
	if c.ExpiresAtMs <= at.UnixMilli() {
		at = time.UnixMilli(c.ExpiresAtMs - 1000)
	}
	approval, err := policy.IssueSupportReconnectApproval(c, operator, "fixture-config", config, at)
	if err != nil {
		t.Fatal("synthetic reconnect approval")
	}
	permit, err := policy.IssueSupportReconnectPermit(c, approval, roots, "fixture-root", f.key, live, operator, at)
	if err != nil {
		t.Fatal("synthetic reconnect permit")
	}
	return &supportReconnectDeviceOffer{Command: c, Permit: permit, Live: live}
}
func reconnectDeviceResult(t *testing.T, offer *supportReconnectDeviceOffer, disposition supportstatus.ReconnectDisposition) supportstatus.ReconnectResult {
	t.Helper()
	hash, err := supportstatus.ReconnectRequestHash(offer.Command)
	if err != nil {
		t.Fatal(err)
	}
	return supportstatus.ReconnectResult{SchemaVersion: 1, Action: supportstatus.ReconnectAction, CommandID: offer.Command.CommandID, RequestHash: hash, PermitHash: identity.Hash([]byte(offer.Permit)), Disposition: disposition}
}
func reconnectDeviceReceipt(input supportstatus.ReconnectResult, at time.Time) supportstatus.ReconnectReceipt {
	hash, _ := supportstatus.ReconnectResultHash(input)
	return supportstatus.ReconnectReceipt{SchemaVersion: 1, Action: supportstatus.ReconnectAction, CommandID: input.CommandID, RequestHash: input.RequestHash, State: string(input.Disposition), ResultHash: hash, AcceptedAtMs: at.UnixMilli()}
}

func TestSupportReconnectDeviceDefaultsPrivateAndUsesProofTransaction(t *testing.T) {
	f := newFixture(t, 1)
	k := key(t)
	session, _, _ := f.register(t, k)
	body := []byte(`{}`)
	for _, path := range []string{supportReconnectOfferPath, supportReconnectResultPath} {
		expect(t, f.call(t, k, "POST", path, session.AccessToken, session.Nonce, body), 404)
	}
	calls := 0
	var effect string
	f.api.supportReconnect = reconnectDeviceFixtureBackend{offer: func(ctx context.Context, tx *sql.Tx, a DeviceAuthority, at time.Time) (*supportReconnectDeviceOffer, error) {
		calls++
		if a.Binding.Device != session.DeviceID || a.Binding.Jkt == "" || a.GrantHash == "" {
			t.Fatal("missing locked device scope")
		}
		effect = statusDeviceEffect(t, ctx, tx, a)
		return nil, nil
	}}
	proof := signed(t, k, "POST", f.origin+supportReconnectOfferPath, session.AccessToken, session.Nonce, body, f.now)
	r := statusDeviceRequest(f, supportReconnectOfferPath, session.AccessToken, proof, body, nil)
	expect(t, r, 204)
	if r.Body.Len() != 0 || r.Header().Get("Content-Type") != "" || r.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("no-offer response exposed a body or caching")
	}
	date, err := http.ParseTime(r.Header().Get("Date"))
	if err != nil || !date.Equal(f.now) {
		t.Fatal("no-offer omitted ordinary trusted Date")
	}
	if effect != statusDeviceVersion(t, f, session.DeviceID) {
		t.Fatal("backend escaped committed proof transaction")
	}
	expect(t, statusDeviceRequest(f, supportReconnectOfferPath, session.AccessToken, proof, body, nil), 401)
	expect(t, f.call(t, k, "GET", supportReconnectOfferPath, session.AccessToken, session.Nonce, nil), 404)
	if calls != 1 {
		t.Fatal("replayed proof or wrong method reached backend")
	}
}

func TestSupportReconnectDeviceOfferRequiresSignedCurrentBinding(t *testing.T) {
	for _, kind := range []string{"valid", "device", "key", "grant", "epoch", "floor", "signature", "status-domain", "foreign-root", "expired", "deadline", "error"} {
		t.Run(kind, func(t *testing.T) {
			f := newFixture(t, 1)
			k := key(t)
			session, _, _ := f.register(t, k)
			before := statusDeviceVersion(t, f, session.DeviceID)
			var effect string
			f.api.supportReconnect = reconnectDeviceFixtureBackend{offer: func(ctx context.Context, tx *sql.Tx, a DeviceAuthority, at time.Time) (*supportReconnectDeviceOffer, error) {
				effect = statusDeviceEffect(t, ctx, tx, a)
				if kind == "error" {
					return nil, ErrUnavailable
				}
				if kind == "foreign-root" {
					f.key = key(t)
				}
				offer := reconnectDeviceOffer(t, f, a, func(c *supportstatus.ReconnectCommand) {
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
				}, 0)
				switch kind {
				case "epoch":
					offer.Live.SecurityEpoch++
				case "floor":
					offer.Live.RevocationFloor++
				case "signature":
					offer.Permit += "x"
				case "status-domain":
					offer.Permit = statusDeviceOffer(t, f, a, nil).Permit
				case "deadline":
					offer.Live.UntilMs = at.UnixMilli()
				}
				return offer, nil
			}}
			r := f.call(t, k, "POST", supportReconnectOfferPath, session.AccessToken, session.Nonce, []byte(`{}`))
			if kind != "valid" {
				want := 403
				if kind == "error" {
					want = 503
				}
				expect(t, r, want)
				if statusDeviceVersion(t, f, session.DeviceID) != before {
					t.Fatal("invalid offer committed delivery")
				}
				return
			}
			expect(t, r, 200)
			canonical, err := policy.Canonical(r.Body.Bytes())
			if err != nil || !bytes.Equal(canonical, r.Body.Bytes()) || r.Body.Len() > 4096 {
				t.Fatal("unbounded or noncanonical offer")
			}
			var fields map[string]json.RawMessage
			if identity.Decode(r.Body.Bytes(), &fields, true) != nil || len(fields) != 2 || fields["command"] == nil || fields["permit"] == nil {
				t.Fatal("offer exposed internal authority")
			}
			var offer supportReconnectDeviceOffer
			if identity.Decode(r.Body.Bytes(), &offer, true) != nil || offer.Command.TargetDevice != session.DeviceID {
				t.Fatal("wrong delivered command")
			}
			if strings.Contains(fmt.Sprintf("%v/%#v", offer, offer), offer.Permit) {
				t.Fatal("diagnostic leaked compact permit")
			}
			if effect != statusDeviceVersion(t, f, session.DeviceID) {
				t.Fatal("offer did not commit in authenticated transaction")
			}
		})
	}
}

func TestSupportReconnectDeviceClosedBodiesAndExactProofBinding(t *testing.T) {
	f := newFixture(t, 1)
	k := key(t)
	session, _, _ := f.register(t, k)
	calls := 0
	f.api.supportReconnect = reconnectDeviceFixtureBackend{offer: func(context.Context, *sql.Tx, DeviceAuthority, time.Time) (*supportReconnectDeviceOffer, error) {
		calls++
		return nil, nil
	}}
	for _, body := range [][]byte{nil, []byte(`null`), []byte(`[]`), []byte(`{} {}`), []byte(`{"parameters":{}}`), []byte(`{"x":1,"x":2}`)} {
		expect(t, f.call(t, k, "POST", supportReconnectOfferPath, session.AccessToken, session.Nonce, body), 400)
	}
	for _, body := range [][]byte{[]byte(`{}`), []byte(`null`), []byte(`{"action":"runtime.status.v1"}`)} {
		expect(t, f.call(t, k, "POST", supportReconnectResultPath, session.AccessToken, session.Nonce, body), 400)
	}
	body := []byte(`{}`)
	for _, headers := range []func(http.Header){func(h http.Header) { h.Set("Origin", "") }, func(h http.Header) { h.Add("Content-Type", "application/json") }, func(h http.Header) { h.Set("Content-Type", "application/json; charset=utf-8") }} {
		proof := signed(t, k, "POST", f.origin+supportReconnectOfferPath, session.AccessToken, session.Nonce, body, f.now)
		expect(t, statusDeviceRequest(f, supportReconnectOfferPath, session.AccessToken, proof, body, headers), 400)
	}
	expect(t, f.call(t, k, "POST", supportReconnectOfferPath, session.AccessToken, session.Nonce, []byte(strings.Repeat(" ", 1025))), 413)
	for _, item := range []struct {
		method, path string
		raw          []byte
	}{{"POST", supportReconnectOfferPath, []byte(`{ }`)}, {"GET", supportReconnectOfferPath, body}, {"POST", supportStatusOfferPath, body}, {"POST", supportReconnectResultPath, body}} {
		proof := signed(t, k, item.method, f.origin+item.path, session.AccessToken, session.Nonce, body, f.now)
		expect(t, f.rawCall("POST", supportReconnectOfferPath, session.AccessToken, proof, item.raw), 401)
	}
	expect(t, f.call(t, key(t), "POST", supportReconnectOfferPath, session.AccessToken, session.Nonce, body), 403)
	if calls != 0 {
		t.Fatal("invalid input reached reconnect backend")
	}
	expect(t, f.call(t, k, "POST", supportReconnectOfferPath, session.AccessToken, session.Nonce, []byte(`{}`+strings.Repeat(" ", 1022))), 204)
	if calls != 1 {
		t.Fatal("bounded empty object was rejected")
	}
}

func TestSupportReconnectDeviceResultPreservesExactReceiptWithinPermit(t *testing.T) {
	for _, disposition := range []supportstatus.ReconnectDisposition{supportstatus.ReconnectAcknowledged, supportstatus.ReconnectDismissed} {
		t.Run(string(disposition), func(t *testing.T) {
			f := newFixture(t, 1)
			k := key(t)
			session, _, _ := f.register(t, k)
			var offer *supportReconnectDeviceOffer
			var first supportstatus.ReconnectReceipt
			var firstRaw, lastRaw []byte
			f.api.supportReconnect = reconnectDeviceFixtureBackend{
				offer: func(ctx context.Context, tx *sql.Tx, a DeviceAuthority, _ time.Time) (*supportReconnectDeviceOffer, error) {
					offer = reconnectDeviceOffer(t, f, a, nil, 0)
					return offer, nil
				},
				result: func(ctx context.Context, tx *sql.Tx, a DeviceAuthority, input supportstatus.ReconnectResult, raw []byte, at time.Time) (supportReconnectDeviceReceipt, error) {
					statusDeviceEffect(t, ctx, tx, a)
					lastRaw = append([]byte(nil), raw...)
					if first.State != "" {
						hash, _ := supportstatus.ReconnectResultHash(input)
						if hash != first.ResultHash || !bytes.Equal(raw, firstRaw) {
							return supportReconnectDeviceReceipt{}, supportstatus.ErrConflict
						}
						return supportReconnectDeviceReceipt{Offer: *offer, Receipt: first}, nil
					}
					p, err := policy.VerifySupportReconnectPermit(offer.Permit, offer.Command, offer.Live, f.api.Roots, at)
					if err != nil || supportstatus.ValidateReconnectResultForCommand(input, p, offer.Command, offer.Live, identity.Hash([]byte(offer.Permit)), at.UnixMilli()) != nil {
						return supportReconnectDeviceReceipt{}, ErrDenied
					}
					first = reconnectDeviceReceipt(input, at)
					firstRaw = append([]byte(nil), raw...)
					return supportReconnectDeviceReceipt{Offer: *offer, Receipt: first}, nil
				},
			}
			expect(t, f.call(t, k, "POST", supportReconnectOfferPath, session.AccessToken, session.Nonce, []byte(`{}`)), 200)
			input := reconnectDeviceResult(t, offer, disposition)
			body := append([]byte(" \n"), statusDeviceBody(t, input)...)
			f.now = f.now.Add(time.Second)
			f.api.Clock = func() time.Time { return f.now }
			r := f.call(t, k, "POST", supportReconnectResultPath, session.AccessToken, session.Nonce, body)
			expect(t, r, 200)
			original := append([]byte(nil), r.Body.Bytes()...)
			got, err := supportstatus.DecodeReconnectReceipt(original)
			if err != nil || got.State != string(disposition) || got.Action != supportstatus.ReconnectAction || !bytes.Equal(lastRaw, body) {
				t.Fatal("receipt or exact proof-bound body changed")
			}
			canonical, err := policy.Canonical(original)
			if err != nil || !bytes.Equal(canonical, original) || len(original) > 1024 {
				t.Fatal("receipt not bounded canonical JSON")
			}
			f.now = f.now.Add(time.Second)
			r = f.call(t, k, "POST", supportReconnectResultPath, session.AccessToken, session.Nonce, body)
			expect(t, r, 200)
			if !bytes.Equal(r.Body.Bytes(), original) {
				t.Fatal("retry renewed first receipt")
			}
			before := statusDeviceVersion(t, f, session.DeviceID)
			expect(t, f.call(t, k, "POST", supportReconnectResultPath, session.AccessToken, session.Nonce, statusDeviceBody(t, input)), 409)
			f.now = time.UnixMilli(offer.Command.ExpiresAtMs + 1)
			expect(t, f.call(t, k, "POST", supportReconnectResultPath, session.AccessToken, session.Nonce, body), 403)
			if statusDeviceVersion(t, f, session.DeviceID) != before {
				t.Fatal("conflicting or expired retry committed effects")
			}
		})
	}
}

func TestSupportReconnectDeviceRejectsUncorrelatedOrExpiredBackendReceipt(t *testing.T) {
	for _, kind := range []string{"action", "disposition", "command", "request", "hash", "accepted-before", "accepted-expiry", "accepted-future", "permit-hash", "raw-mutation", "deadline", "expired", "disabled", "session", "error"} {
		t.Run(kind, func(t *testing.T) {
			f := newFixture(t, 1)
			k := key(t)
			session, _, _ := f.register(t, k)
			var offer *supportReconnectDeviceOffer
			calls := 0
			f.api.supportReconnect = reconnectDeviceFixtureBackend{
				offer: func(ctx context.Context, tx *sql.Tx, a DeviceAuthority, _ time.Time) (*supportReconnectDeviceOffer, error) {
					offer = reconnectDeviceOffer(t, f, a, nil, 0)
					return offer, nil
				},
				result: func(ctx context.Context, tx *sql.Tx, a DeviceAuthority, input supportstatus.ReconnectResult, raw []byte, at time.Time) (supportReconnectDeviceReceipt, error) {
					calls++
					statusDeviceEffect(t, ctx, tx, a)
					if kind == "error" {
						return supportReconnectDeviceReceipt{}, ErrUnavailable
					}
					receipt := reconnectDeviceReceipt(input, at)
					out := *offer
					switch kind {
					case "action":
						receipt.Action = supportstatus.Action
					case "disposition":
						receipt.State = "dismissed"
					case "command":
						receipt.CommandID = random()
					case "request":
						receipt.RequestHash = random()
					case "hash":
						receipt.ResultHash = random()
					case "accepted-before":
						receipt.AcceptedAtMs = offer.Command.RequestedAtMs - 1
					case "accepted-expiry":
						receipt.AcceptedAtMs = offer.Command.ExpiresAtMs
					case "accepted-future":
						receipt.AcceptedAtMs = at.UnixMilli() + 1000
					case "raw-mutation":
						raw[0] ^= 1
					case "deadline":
						out.Live.UntilMs = at.UnixMilli()
					}
					return supportReconnectDeviceReceipt{Offer: out, Receipt: receipt}, nil
				},
			}
			expect(t, f.call(t, k, "POST", supportReconnectOfferPath, session.AccessToken, session.Nonce, []byte(`{}`)), 200)
			input := reconnectDeviceResult(t, offer, supportstatus.ReconnectAcknowledged)
			f.now = f.now.Add(time.Second)
			f.api.Clock = func() time.Time { return f.now }
			if kind == "permit-hash" {
				input.PermitHash = random()
			}
			if kind == "expired" {
				f.now = time.UnixMilli(offer.Command.ExpiresAtMs + 1)
			}
			if kind == "session" {
				f.now = f.now.Add(601 * time.Second)
			}
			if kind == "disabled" {
				if _, err := fixtureOwner.Exec(`UPDATE identity_accounts SET enabled=false WHERE owner=$1`, Owner(f.grant.Issuer, f.grant.Subject)); err != nil {
					t.Fatal(err)
				}
			}
			before := statusDeviceVersion(t, f, session.DeviceID)
			r := f.call(t, k, "POST", supportReconnectResultPath, session.AccessToken, session.Nonce, statusDeviceBody(t, input))
			want := 503
			if kind == "permit-hash" || kind == "deadline" || kind == "expired" || kind == "disabled" || kind == "session" {
				want = 403
			}
			expect(t, r, want)
			if statusDeviceVersion(t, f, session.DeviceID) != before {
				t.Fatal("invalid receipt committed backend effect")
			}
			if (kind == "disabled" || kind == "session") && calls != 0 {
				t.Fatal("retired device authority reached backend")
			}
		})
	}
}

type reconnectDelayedReader struct {
	reader io.Reader
	delay  time.Duration
}

func (r *reconnectDelayedReader) Read(p []byte) (int, error) {
	if r.delay > 0 {
		time.Sleep(r.delay)
		r.delay = 0
	}
	return r.reader.Read(p)
}
func TestSupportReconnectDeviceDeadlineIncludesRequestBodyRead(t *testing.T) {
	f := newFixture(t, 1)
	k := key(t)
	session, _, _ := f.register(t, k)
	before := statusDeviceVersion(t, f, session.DeviceID)
	f.api.supportReconnect = reconnectDeviceFixtureBackend{offer: func(ctx context.Context, tx *sql.Tx, a DeviceAuthority, _ time.Time) (*supportReconnectDeviceOffer, error) {
		statusDeviceEffect(t, ctx, tx, a)
		return reconnectDeviceOffer(t, f, a, nil, f.now.UnixMilli()+100), nil
	}}
	body := []byte(`{}`)
	proof := signed(t, k, "POST", f.origin+supportReconnectOfferPath, session.AccessToken, session.Nonce, body, f.now)
	r := httptest.NewRequest(http.MethodPost, f.origin+supportReconnectOfferPath, &reconnectDelayedReader{reader: bytes.NewReader(body), delay: 150 * time.Millisecond})
	r.RemoteAddr = "127.0.0.1:12345"
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Authorization", "DPoP "+session.AccessToken)
	r.Header.Set("DPoP", proof)
	w := httptest.NewRecorder()
	f.api.ServeHTTP(w, r)
	expect(t, w, 403)
	if statusDeviceVersion(t, f, session.DeviceID) != before {
		t.Fatal("slow body read restarted permit lifetime")
	}
}

func TestSupportReconnectDeviceCommitPastPermitWithholdsReceipt(t *testing.T) {
	f := newFixture(t, 1)
	k := key(t)
	session, _, _ := f.register(t, k)
	var offer *supportReconnectDeviceOffer
	var effect string
	f.api.supportReconnect = reconnectDeviceFixtureBackend{
		offer: func(ctx context.Context, tx *sql.Tx, a DeviceAuthority, _ time.Time) (*supportReconnectDeviceOffer, error) {
			offer = reconnectDeviceOffer(t, f, a, nil, f.now.Add(2*time.Second).UnixMilli())
			return offer, nil
		},
		result: func(ctx context.Context, tx *sql.Tx, a DeviceAuthority, input supportstatus.ReconnectResult, _ []byte, at time.Time) (supportReconnectDeviceReceipt, error) {
			effect = statusDeviceEffect(t, ctx, tx, a)
			return supportReconnectDeviceReceipt{Offer: *offer, Receipt: reconnectDeviceReceipt(input, at)}, nil
		},
	}
	expect(t, f.call(t, k, "POST", supportReconnectOfferPath, session.AccessToken, session.Nonce, []byte(`{}`)), 200)
	if _, err := fixtureOwner.Exec(`CREATE FUNCTION reconnect_fixture_commit_wait() RETURNS trigger LANGUAGE plpgsql AS $$
	 BEGIN PERFORM pg_advisory_xact_lock(hashtextextended('synthetic/reconnect/commit',0));RETURN NEW;END$$;
	 CREATE CONSTRAINT TRIGGER reconnect_fixture_commit_wait AFTER UPDATE ON identity_devices
	 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION reconnect_fixture_commit_wait()`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := fixtureOwner.Exec(`DROP TRIGGER IF EXISTS reconnect_fixture_commit_wait ON identity_devices;DROP FUNCTION IF EXISTS reconnect_fixture_commit_wait()`); err != nil {
			t.Error(err)
		}
	})
	lock, err := fixtureOwner.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Rollback()
	if _, err = lock.Exec(`SELECT pg_advisory_xact_lock(hashtextextended('synthetic/reconnect/commit',0))`); err != nil {
		t.Fatal(err)
	}
	input := reconnectDeviceResult(t, offer, supportstatus.ReconnectAcknowledged)
	body := statusDeviceBody(t, input)
	proof := signed(t, k, "POST", f.origin+supportReconnectResultPath, session.AccessToken, session.Nonce, body, f.now)
	done := make(chan *httptest.ResponseRecorder, 1)
	releaseAfter := time.Now().Add(2200 * time.Millisecond)
	go func() {
		done <- statusDeviceRequest(f, supportReconnectResultPath, session.AccessToken, proof, body, nil)
	}()
	waiting := false
	for deadline := time.Now().Add(time.Second); time.Now().Before(deadline); {
		if err = fixtureOwner.QueryRow(`SELECT EXISTS(SELECT 1 FROM pg_locks WHERE locktype='advisory' AND NOT granted
		 AND classid::bigint=((hashtextextended('synthetic/reconnect/commit',0)>>32)&4294967295)
		 AND objid::bigint=(hashtextextended('synthetic/reconnect/commit',0)&4294967295))`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !waiting {
		t.Fatal("device response did not reach the actual deferred COMMIT lock")
	}
	if remaining := time.Until(releaseAfter); remaining > 0 {
		time.Sleep(remaining)
	}
	if err = lock.Rollback(); err != nil {
		t.Fatal(err)
	}
	select {
	case response := <-done:
		expect(t, response, 503)
		if strings.Contains(response.Body.String(), input.CommandID) || strings.Contains(response.Body.String(), "acknowledged") {
			t.Fatal("late successful receipt escaped opaque error")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("device response did not complete after released commit lock")
	}
	if effect == "" || effect != statusDeviceVersion(t, f, session.DeviceID) {
		t.Fatal("commit-wait fixture did not preserve the actual committed effect")
	}
}
