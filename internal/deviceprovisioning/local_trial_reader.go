package deviceprovisioning

import (
	"context"
	"crypto/ecdsa"
	"database/sql"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/catalog"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/localtrial"
)

// The CONFIG constructor requires a retention port even when its only
// consumer is the trial delivery reader. Never install a writer on this path.
type localTrialReadOnlyRetention struct{}

func (localTrialReadOnlyRetention) RetainFirst(context.Context, *sql.Tx, LocalTrialConfigAdmission, []byte, time.Time) ([]byte, error) {
	return nil, enrollment.ErrDenied
}

func localTrialReaderTrust(scope LocalTrialConfigScope, configRoots, policyRoots map[string]*ecdsa.PublicKey) (map[string]*ecdsa.PublicKey, map[string]*ecdsa.PublicKey, error) {
	if scope.AdmissionID != "" || len(scope.ServiceAuthority) != 43 || !archiveAdmissionDigest(scope.ServiceAuthority) {
		return nil, nil, enrollment.ErrDenied
	}
	clock := localTrialClockPolicy{version: scope.ClockVersion, trialMs: scope.TrialMs, reserveMs: scope.ReserveMs, hash: scope.ClockPolicyHash}
	raw, err := clock.bytes()
	clear(raw)
	if err != nil {
		return nil, nil, enrollment.ErrDenied
	}
	config, err := localTrialOwnedRoots(configRoots)
	if err != nil {
		return nil, nil, enrollment.ErrDenied
	}
	policy, err := localTrialOwnedRoots(policyRoots)
	if err != nil {
		return nil, nil, enrollment.ErrDenied
	}
	for id, key := range policy {
		if config[id] != nil {
			return nil, nil, enrollment.ErrDenied
		}
		for _, other := range config {
			if key.Equal(other) {
				return nil, nil, enrollment.ErrDenied
			}
		}
	}
	return config, policy, nil
}

// NewLocalTrialReaderFactory binds the publisher's restricted read ports to
// one declared installation. Supply a service and clock policy without an
// admission ID. The router selects the ID. Delivery authenticates the
// original proof and verifies both records on every read.
// Configure the owners before serving and keep them immutable while in use.
func NewLocalTrialReaderFactory(ctx context.Context, c *ConfigurationControl, store *enrollment.Store, sources *catalog.Store,
	baseline *LocalTrialBaselineClient, scope LocalTrialConfigScope, configRoots, policyRoots map[string]*ecdsa.PublicKey) (LocalTrialReaderFactory, error) {
	if ctx == nil || ctx.Err() != nil || c == nil || !c.localTrialPreflight.matches(c) ||
		store == nil || store.DB == c.Store.DB || !store.TrialReaderReady(store.DB) || !sources.TrialSourceReady(store.DB) ||
		baseline == nil || baseline.client == nil || baseline.endpoint == "" {
		return nil, enrollment.ErrDenied
	}
	config, policy, err := localTrialReaderTrust(scope, configRoots, policyRoots)
	if err != nil {
		return nil, enrollment.ErrDenied
	}
	owner := c.localTrialPreflight
	publisher, catalogReader, client := *store, *sources, *baseline
	verifier := c.Verifier
	if owner.grouped {
		verifier = owner.verifiers
	}
	current := func() bool {
		return c.localTrialPreflight == owner && owner.matches(c) && owner.store.TrialReaderReady(owner.db) &&
			store.TrialReaderReady(publisher.DB) && sources.TrialSourceReady(publisher.DB) && *baseline == client
	}
	start, stop := context.WithTimeout(ctx, 5*time.Second)
	defer stop()
	if !current() || ConfigurationRuntimeRole(start, owner.db, false) != nil ||
		localtrial.AdmissionPreflight(start, owner.db, false) != nil || checkLocalTrialBootstrapOwner(start, publisher.DB) != nil {
		return nil, enrollment.ErrDenied
	}
	retained, err := NewSQLLocalTrialPolicyStore(start, publisher.DB)
	if err != nil {
		return nil, enrollment.ErrDenied
	}
	if _, err = localtrial.AdmissionEpoch(start, owner.admission.head); err != nil || start.Err() != nil || !current() {
		return nil, enrollment.ErrDenied
	}

	return func(ctx context.Context, id string) (*LocalTrialDelivery, error) {
		if ctx == nil || ctx.Err() != nil || len(id) != 43 || !archiveAdmissionDigest(id) || !current() {
			return nil, enrollment.ErrDenied
		}
		step, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		epoch, err := localtrial.AdmissionEpoch(step, owner.admission.head)
		if err != nil || !current() {
			return nil, enrollment.ErrDenied
		}
		// Each reader pins the epoch at open. Every subsequent capture and
		// locked verification must observe the same live epoch.
		head := func(ctx context.Context) (int64, error) {
			if !current() || ctx == nil || ctx.Err() != nil {
				return 0, enrollment.ErrDenied
			}
			n, err := owner.admission.head(ctx)
			if err != nil || n != epoch || ctx.Err() != nil || !current() {
				return 0, enrollment.ErrDenied
			}
			return n, nil
		}
		bound := scope
		bound.AdmissionID = id
		auth, err := NewAuthenticatedLocalTrialConfigAuthority(step, &publisher, verifier, head, owner.origin, owner.acr,
			owner.roots, &client, bound)
		if err != nil {
			return nil, enrollment.ErrDenied
		}
		compiler, err := NewLocalTrialConfigApprover(step, &publisher, &catalogReader, owner.origin, owner.roots, auth, localTrialReadOnlyRetention{})
		if err != nil {
			return nil, enrollment.ErrDenied
		}
		authority, err := NewAuthenticatedLocalTrialPolicyAuthority(auth, &catalogReader)
		if err != nil {
			return nil, enrollment.ErrDenied
		}
		reader, err := NewLocalTrialPolicyReader(id, authority, retained, config)
		if err != nil {
			return nil, enrollment.ErrDenied
		}
		custody, err := NewLocalTrialPolicyCustody(reader, policy)
		if err != nil {
			return nil, enrollment.ErrDenied
		}
		delivery, err := NewLocalTrialDelivery(compiler, custody)
		if err != nil || delivery.id != id || delivery.service != bound.ServiceAuthority {
			return nil, enrollment.ErrDenied
		}
		if _, err = localtrial.AdmissionEpoch(step, head); err != nil || step.Err() != nil {
			return nil, enrollment.ErrDenied
		}
		return delivery, nil
	}, nil
}
