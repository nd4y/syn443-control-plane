//go:build postgres

package enrollment

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
)

type subscriptionConfirmation struct {
	fixtureConfigurationFence
	confirmed int64
	err       error
	checks    int
}

func (f *subscriptionConfirmation) LockWithSubscriptionExpiry(ctx context.Context, tx *sql.Tx, now time.Time) (int64, error) {
	f.checks++
	if err := f.Lock(ctx, tx, now); err != nil {
		return 0, err
	}
	return f.confirmed, f.err
}

func fetchExpiryPolicy(t *testing.T, f *fixture, signer *ecdsa.PrivateKey, s Session, scope bool, values ...string) *httptest.ResponseRecorder {
	t.Helper()
	url := f.origin + "/v1/device/policy"
	r := httptest.NewRequest(http.MethodGet, url, nil)
	r.RemoteAddr = "127.0.0.1:12345"
	r.Header.Set("Authorization", "DPoP "+s.AccessToken)
	r.Header.Set("DPoP", signed(t, signer, http.MethodGet, url, s.AccessToken, s.Nonce, nil, f.now))
	if scope {
		r.Header.Set(acceptMeasurementScope, "1")
	}
	for _, value := range values {
		r.Header.Add(acceptSubscriptionExpiry, value)
	}
	out := httptest.NewRecorder()
	f.api.ServeHTTP(out, r)
	return out
}

func TestSQLSubscriptionExpiryReceiptRequiresExactOptInAndPublication(t *testing.T) {
	f := newFixture(t, 1)
	signer := key(t)
	config := measurementScopePreparation(t)
	config.UntilMs = f.now.Add(10 * time.Minute).UnixMilli()
	config.SubscriptionExpiresMs = config.UntilMs
	fence := &subscriptionConfirmation{confirmed: config.UntilMs}
	config.Fence = fence
	caps := append(slices.Clone(f.grant.Template.RequiredCapabilities), config.RequiredCapabilities...)
	s, _, _ := f.registerWithCapabilities(t, signer, append(caps, policy.DecisionBundleCapability))
	publisher := f.publisher()
	publisher.Configurations = fixtureConfigurationAuthority(func(context.Context, ConfigurationTarget, time.Time) (*PreparedConfiguration, error) {
		return config, nil
	})
	publish := func() {
		t.Helper()
		if err := publisher.publish(t.Context(), s.DeviceID, f.now); err != nil {
			t.Fatal(err)
		}
	}
	publish()
	if fence.calls != 2 || fence.checks != 1 {
		t.Fatal("the provider boundary must be confirmed at the final fence")
	}
	read := func(scope bool, values ...string) *httptest.ResponseRecorder {
		t.Helper()
		r := fetchExpiryPolicy(t, f, signer, s, scope, values...)
		expect(t, r, http.StatusOK)
		return r
	}
	legacy := read(false)
	for _, opt := range [][]string{nil, {""}, {"0"}, {"true"}, {"01"}, {"1", "1"}, {"1, 1"}} {
		r := read(false, opt...)
		if len(r.Header().Values(subscriptionExpiryHeader)) != 0 || !bytes.Equal(legacy.Body.Bytes(), r.Body.Bytes()) {
			t.Fatal("a missing or ambiguous opt-in exposed metadata or changed the policy")
		}
	}
	both := read(true, "1")
	just := read(false, "1")
	witness := just.Header().Get(subscriptionExpiryHeader)
	thumb, err := identity.PublicJWK(&signer.PublicKey).Thumbprint()
	if err != nil {
		t.Fatal(err)
	}
	bundle := legacy.Body.String()
	p, err := policy.VerifyBound(bundle, f.api.Roots, s.DeviceID, thumb, f.now)
	if err != nil || p.OfflineUntilMs != config.UntilMs || p.Revision != 1 {
		t.Fatal("signed lease did not match the approved source", err)
	}
	if len(just.Header().Values(subscriptionExpiryHeader)) != 1 || just.Header().Get(measurementScopeHeader) != "" ||
		both.Header().Get(subscriptionExpiryHeader) != witness || both.Header().Get(measurementScopeHeader) == "" ||
		just.Body.String() != bundle || both.Body.String() != bundle || just.Header().Get("ETag") != legacy.Header().Get("ETag") ||
		both.Header().Get("ETag") != legacy.Header().Get("ETag") || just.Header().Get("Cache-Control") != "no-store" ||
		policy.VerifySubscriptionExpiry(witness, bundle, p, f.api.Roots, f.now) != nil {
		t.Fatal("optional receipts must be independent and bound to the exact unchanged policy")
	}
	load := func() []byte {
		t.Helper()
		var value []byte
		if err := fixtureOwner.QueryRow("SELECT publication_subscription_expiry FROM identity_devices WHERE id=$1", s.DeviceID).Scan(&value); err != nil {
			t.Fatal(err)
		}
		return value
	}
	sealed := load()
	raw, err := f.worker.Open(sealed, subscriptionExpiryAAD(s.DeviceID, p.Revision, bundle))
	if err != nil || string(raw) != witness || bytes.Contains(sealed, raw) {
		t.Fatal("receipt not sealed for its own revision", err)
	}
	for _, db := range []*sql.DB{fixtureAPI, fixturePublisher} {
		if _, err := db.Exec("UPDATE identity_devices SET publication_subscription_expiry=NULL WHERE id=$1", s.DeviceID); err == nil {
			t.Fatal("an isolated metadata rewrite must fail")
		}
	}
	wrong := fetchExpiryPolicy(t, f, key(t), s, false, "1")
	expect(t, wrong, http.StatusForbidden)
	if len(wrong.Header().Values(subscriptionExpiryHeader)) != 0 {
		t.Fatal("invalid binding got a subscription status")
	}

	// A temporary publication failure keeps the last good policy available.
	// Its old provider confirmation must not look like a current observation.
	if _, err = fixturePublisher.Exec("UPDATE identity_devices SET publication_error='configuration_pending' WHERE id=$1", s.DeviceID); err != nil {
		t.Fatal(err)
	}
	if stale := read(false, "1"); stale.Header().Get(subscriptionExpiryHeader) != "" || stale.Body.String() != bundle {
		t.Fatal("publication error leaked the old provider label or hid the policy")
	}
	publish()
	fresh := read(false, "1")
	if fresh.Header().Get(subscriptionExpiryHeader) == "" || fresh.Header().Get(subscriptionExpiryHeader) == witness ||
		fresh.Body.String() == bundle || bytes.Equal(sealed, load()) {
		t.Fatal("renewal must replace the bound receipt")
	}
	config.SubscriptionExpiresMs = 0
	publish()
	if load() != nil || len(read(false, "1").Header().Values(subscriptionExpiryHeader)) != 0 {
		t.Fatal("renewal without provider evidence must clear a previous label")
	}
}

func TestSQLSubscriptionExpiryFallbacksPreserveAuthorization(t *testing.T) {
	const deadline, late = time.Minute, 3 * time.Hour
	for _, c := range []struct {
		name      string
		deadline  time.Duration
		provider  time.Duration
		confirmed time.Duration
		wantCheck bool
	}{
		{"missing", deadline, 0, deadline, false},
		{"earlier-configuration", deadline, deadline + time.Second, deadline + time.Second, false},
		{"earlier-grant", late, late, late, false},
		{"unlinked", deadline, deadline, deadline, false},
		{"unlink-after-managed", deadline, deadline, deadline, false},
		{"legacy-fence", deadline, deadline, deadline, false},
		{"missing-on-recheck", deadline, deadline, 0, true},
		{"changed-on-recheck", deadline, deadline, deadline + time.Second, true},
		{"denied-on-recheck", deadline, deadline, deadline, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t, 1)
			signer := key(t)
			s, _, _ := f.registerWithCapabilities(t, signer, slices.Clone(f.grant.Template.RequiredCapabilities))
			publisher := f.publisher()
			at := func(offset time.Duration) int64 {
				if offset == 0 {
					return 0
				}
				return f.now.Add(offset).UnixMilli()
			}
			prepared, _, _ := configuredPreparation(t)
			prepared.Source = measurementScopePreparation(t).Source
			prepared.UntilMs = at(c.deadline)
			publisher.Configurations = fixtureConfigurationAuthority(func(context.Context, ConfigurationTarget, time.Time) (*PreparedConfiguration, error) {
				return prepared, nil
			})
			// A denied change must leave a previously issued policy readable.
			// Once a device is managed, dropping its source is forbidden.
			if c.name == "unlink-after-managed" || c.name == "denied-on-recheck" {
				if err := publisher.publish(t.Context(), s.DeviceID, f.now); err != nil {
					t.Fatal("seed managed publication", err)
				}
			}
			fence := &subscriptionConfirmation{confirmed: at(c.confirmed)}
			prepared.SubscriptionExpiresMs = at(c.provider)
			prepared.Fence = fence
			wantLocks := 2
			var wantErr error
			switch c.name {
			case "unlinked":
				prepared.Source = ConfigurationSource{}
			case "unlink-after-managed":
				prepared.Source = ConfigurationSource{}
				wantLocks, wantErr = 0, ErrDenied
			case "legacy-fence":
				prepared.Fence = &fence.fixtureConfigurationFence
			case "denied-on-recheck":
				fence.err, wantErr = ErrDenied, ErrDenied
			}
			var before int64
			if err := fixtureOwner.QueryRow("SELECT revision FROM identity_devices WHERE id=$1", s.DeviceID).Scan(&before); err != nil {
				t.Fatal(err)
			}
			err := publisher.publish(t.Context(), s.DeviceID, f.now)
			if fence.calls != wantLocks || fence.checks > 1 || (fence.checks == 1) != c.wantCheck {
				t.Fatal("provider check was skipped or replaced a required authorization", err)
			}
			if !errors.Is(err, wantErr) {
				t.Fatal("optional metadata changed publication authorization", err)
			}
			r := fetchExpiryPolicy(t, f, signer, s, false, "1")
			expect(t, r, http.StatusOK)
			var after int64
			var missing bool
			if err := fixtureOwner.QueryRow("SELECT revision,publication_subscription_expiry IS NULL FROM identity_devices WHERE id=$1", s.DeviceID).Scan(&after, &missing); err != nil {
				t.Fatal(err)
			}
			if wantErr == nil {
				before++
			}
			if !missing || after != before || len(r.Header().Values(subscriptionExpiryHeader)) != 0 {
				t.Fatal("unconfirmed provider status leaked or an unauthorized policy was published")
			}
		})
	}
}
