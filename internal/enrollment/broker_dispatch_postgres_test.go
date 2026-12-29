//go:build postgres

package enrollment

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// Exercise the actual account read and creation with the restricted worker.
// Hold the first TLS response while the test changes durable authority.
func TestSQLBrokerDispatchAfterAccountCheck(t *testing.T) {
	for _, scenario := range []string{"account-retry", "device-revoked", "request-expired", "lease-replaced", "post-uncertain"} {
		t.Run(scenario, func(t *testing.T) {
			f := newBrokerFixture(t)
			f.reserve(t)
			start := f.clock
			const remaining = 250 * time.Millisecond
			if scenario == "request-expired" {
				start = time.UnixMilli(f.scope.DeadlineMs).Add(-remaining)
			}
			var operation string
			if err := fixtureOwner.QueryRow(`SELECT operation FROM identity_overlay_broker
				WHERE device=$1 AND namespace=$2 AND reference=$3 AND version=$4`,
				f.session.DeviceID, f.request.Namespace, f.request.Reference, f.request.Version).Scan(&operation); err != nil {
				t.Fatal(err)
			}

			provider := newBrokerDispatchTLS(t, f, scenario, operation)
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			done := make(chan struct{})
			var outcome error
			go func() {
				defer close(done)
				outcome = f.worker.RunOverlayBrokerOnce(ctx, provider.resources, start)
			}()
			defer func() {
				cancel()
				select {
				case <-done:
				case <-time.After(2 * time.Second):
					t.Error("broker worker did not stop")
				}
			}()
			select {
			case <-provider.entered:
			case <-done:
				t.Fatal("worker exited before the account check")
			case <-ctx.Done():
				t.Fatal("account check did not start")
			}
			var lease string
			var until int64
			err := fixtureOwner.QueryRowContext(ctx, `SELECT lease,lease_until_ms FROM identity_overlay_broker
				WHERE operation=$1 AND state='queued' AND NOT retire AND NOT withdraw_key AND attempts=1
				AND lease<>'' AND lease_until_ms>$2 AND dispatched_ms=0 AND secret IS NULL AND provider_id=''`,
				operation, start.UnixMilli()).Scan(&lease, &until)
			if err != nil || provider.posts.Load() != 0 {
				t.Fatal("account read consumed dispatch authority")
			}
			switch scenario {
			case "device-revoked":
				body, _ := json.Marshal(map[string]string{"requestId": random()})
				expect(t, f.fixture.call(t, f.client, "POST", "/v1/device/revoke", f.session.AccessToken, f.session.Nonce, body), 204)
			case "request-expired":
				// The worker measures elapsed time from before the account read.
				// Hold this response for the entire remaining credential lifetime.
				select {
				case <-time.After(remaining):
				case <-ctx.Done():
					t.Fatal("account read expired before the test boundary")
				}
			case "lease-replaced":
				successor := random()
				if err := fixtureOwner.QueryRowContext(ctx, `UPDATE identity_overlay_broker SET lease=$1
					WHERE operation=$2 AND lease=$3 RETURNING lease`, successor, operation, lease).Scan(&lease); err != nil {
					t.Fatal(err)
				}
			}
			close(provider.release)
			select {
			case <-done:
				err = outcome
			case <-ctx.Done():
				t.Fatal("worker did not finish after account read")
			}

			switch scenario {
			case "device-revoked":
				if !errors.Is(err, ErrConflict) || f.worker.RunOverlayBrokerOnce(ctx, provider.resources, time.UnixMilli(until)) != nil {
					t.Fatal("revocation did not stop creation and retire the reservation")
				}
				var retired bool
				err = fixtureOwner.QueryRowContext(ctx, `SELECT state='retired' AND retire AND withdraw_key
					AND dispatched_ms=0 AND secret IS NULL AND provider_id='' FROM identity_overlay_broker
					WHERE operation=$1`, operation).Scan(&retired)
				if err != nil || !retired {
					t.Fatal("revoked reservation retained dispatch authority")
				}
			case "request-expired":
				if err != nil {
					t.Fatal("expired reservation did not close locally")
				}
				requireUndispatchedBroker(t, f, "cleared", "", 0)
			case "lease-replaced":
				if !errors.Is(err, ErrConflict) {
					t.Fatal("former worker did not report the lost lease")
				}
				requireUndispatchedBroker(t, f, "queued", lease, until)
			default:
				if err != nil {
					t.Fatal("worker did not preserve the provider outcome")
				}
				provider.checkRecovery(t, ctx, f, scenario, operation)
				return
			}
			if provider.accounts.Load() != 1 || provider.posts.Load() != 0 || provider.lists.Load() != 0 {
				t.Fatal("stale worker contacted the provider after the account read")
			}
		})
	}
}

type brokerDispatchTLS struct {
	resources              *BrokerResources
	entered, release       chan struct{}
	accounts, posts, lists atomic.Int32
}

func newBrokerDispatchTLS(t *testing.T, f *brokerFixture, scenario, operation string) *brokerDispatchTLS {
	t.Helper()
	p := &brokerDispatchTLS{entered: make(chan struct{}), release: make(chan struct{})}
	resource := brokerResourceExample()
	resource.ResourceID = f.scope.Binding.Address.ResourceID
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Token "+resource.Token {
			t.Error("provider authentication failed")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.Method + " " + r.URL.Path {
		case "GET /api/accounts":
			if p.accounts.Add(1) == 1 {
				close(p.entered)
				select {
				case <-p.release:
				case <-r.Context().Done():
					return
				}
				if scenario == "account-retry" {
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
			}
			_ = json.NewEncoder(w).Encode([]map[string]string{{"id": resource.AccountID}})
		case "POST /api/setup-keys":
			var request struct{ Name string }
			var committed bool
			if p.posts.Add(1) != 1 || json.NewDecoder(r.Body).Decode(&request) != nil || request.Name != "syn443-"+operation ||
				fixtureOwner.QueryRowContext(r.Context(), `SELECT state='dispatched' AND dispatched_ms>0
				AND dispatched_ms<deadline_ms AND dispatched_ms<lease_until_ms AND NOT retire AND NOT withdraw_key
				FROM identity_overlay_broker WHERE operation=$1`, operation).Scan(&committed) != nil || !committed {
				t.Error("unexpected or uncommitted setup creation")
				w.WriteHeader(http.StatusConflict)
				return
			}
			if scenario == "post-uncertain" {
				// The operation exists but its creation response is lost.
				panic(http.ErrAbortHandler)
			}
			key := dispatchKeyMetadata(f, operation)
			key["key"] = f.provider.key.Secret
			_ = json.NewEncoder(w).Encode(key)
		case "GET /api/setup-keys":
			if p.lists.Add(1) != 1 || scenario != "post-uncertain" || p.posts.Load() != 1 {
				t.Error("unexpected reconciliation")
			}
			_ = json.NewEncoder(w).Encode([]map[string]any{dispatchKeyMetadata(f, operation)})
		default:
			t.Error("unexpected provider request")
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	t.Cleanup(server.Close)
	resource.APIOrigin = server.URL
	resource.RootCA = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))
	resource.AllowedNetworks = []string{"127.0.0.1/32"}
	var err error
	p.resources, err = NewBrokerResources([]BrokerResource{resource}, true)
	if err != nil {
		t.Fatal("invalid TLS broker fixture")
	}
	return p
}

func dispatchKeyMetadata(f *brokerFixture, operation string) map[string]any {
	return map[string]any{"id": f.provider.key.ID, "name": "syn443-" + operation, "type": "one-off",
		"valid": true, "revoked": false, "used_times": 0, "usage_limit": 1, "auto_groups": f.scope.Groups,
		"expires": f.now.Add(24 * time.Hour)}
}

func (p *brokerDispatchTLS) checkRecovery(t *testing.T, ctx context.Context, f *brokerFixture, scenario, operation string) {
	t.Helper()
	lost := scenario == "post-uncertain"
	first, last, mutations := "queued", "issued", int32(0)
	if lost {
		first, last, mutations = "uncertain", "disabled", 1
	}
	var next int64
	err := fixtureOwner.QueryRowContext(ctx, `SELECT next_ms FROM identity_overlay_broker
		WHERE operation=$1 AND state=$2 AND (dispatched_ms>0)=$3 AND attempts=1 AND lease='' AND lease_until_ms=0
		AND secret IS NULL AND provider_id='' AND next_ms>created_ms AND next_ms<deadline_ms`,
		operation, first, lost).Scan(&next)
	if err != nil || p.posts.Load() != mutations || p.accounts.Load() != 1 || p.lists.Load() != 0 {
		t.Fatal("broker confused a failed account read with an attempted creation")
	}
	if err = f.worker.RunOverlayBrokerOnce(ctx, p.resources, time.UnixMilli(next)); err != nil {
		t.Fatal("provider recovery failed")
	}
	var recovered bool
	err = fixtureOwner.QueryRowContext(ctx, `SELECT state=$2 AND attempts=2 AND dispatched_ms>0
		AND provider_id=$3 AND (secret IS NULL)=$4 AND provider_used=0 AND peer_evidence IS NULL
		AND reference=$5 AND version=$6 AND namespace=$7 AND deadline_ms=$8
		FROM identity_overlay_broker WHERE operation=$1`, operation, last, f.provider.key.ID, lost,
		f.request.Reference, f.request.Version, f.request.Namespace, f.scope.DeadlineMs).Scan(&recovered)
	if err != nil || !recovered || p.posts.Load() != 1 || p.accounts.Load() != 2 || p.lists.Load() != mutations {
		t.Fatal("provider recovery changed the reservation, repeated creation or restored a lost secret")
	}
}
