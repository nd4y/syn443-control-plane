//go:build postgres

package deviceprovisioning

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"maps"
	"testing"

	"github.com/nd4y/syn443-control-plane/internal/catalog"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/localtrial"
)

type trialReaderInputs struct {
	control        *ConfigurationControl
	publisher      *enrollment.Store
	sources        *catalog.Store
	client         *LocalTrialBaselineClient
	scope          LocalTrialConfigScope
	config, policy map[string]*ecdsa.PublicKey
}

func trialReaderInputsFor(x *authenticatedTrialPolicyFixture) trialReaderInputs {
	auth := x.signer.approver.authority.(*authenticatedTrialAuthority)
	scope := auth.scope
	scope.AdmissionID = ""
	return trialReaderInputs{
		control: x.f.control, publisher: auth.store, sources: x.signer.approver.compiler.Sources, client: auth.baseline,
		scope: scope, config: maps.Clone(x.roots), policy: map[string]*ecdsa.PublicKey{"joined-policy": &x.policyKey.PublicKey},
	}
}

func (in trialReaderInputs) install(ctx context.Context) (LocalTrialReaderFactory, error) {
	return NewLocalTrialReaderFactory(ctx, in.control, in.publisher, in.sources, in.client, in.scope, in.config, in.policy)
}

func (in trialReaderInputs) factory(t *testing.T) LocalTrialReaderFactory {
	t.Helper()
	open, err := in.install(t.Context())
	if err != nil || open == nil {
		t.Fatal("bind publisher read ports to declared installation", err)
	}
	return open
}

func openTrialReader(t *testing.T, open LocalTrialReaderFactory, id string) *LocalTrialDelivery {
	t.Helper()
	reader, err := open(t.Context(), id)
	if err != nil || reader == nil || reader.id != id || reader.proof() != nil || reader.projection() != nil {
		t.Fatal("expected a fresh reader for the exact locator", err)
	}
	return reader
}

func TestLocalTrialReaderFactoryServesRetainedPermitWithoutWriters(t *testing.T) {
	d := newTrialDeliveryCase(t)
	d.issue(t)
	x, f := d.x, d.x.f
	enableTrialReady(t, f.control)
	before := trialProtocolCounts(t)
	in := trialReaderInputsFor(x)
	if x.signer.key.D.Sign() != 0 || d.issuer.key.D.Sign() != 0 {
		t.Fatal("expected both signing owners to have withdrawn")
	}
	x.policyKey.D.SetInt64(0)
	x.signer, x.policyKey, x.source, d.issuer = nil, nil, nil, nil
	open := in.factory(t)
	clear(in.config)
	clear(in.policy)
	router, err := NewLocalTrialRouter(f.control, open)
	if err != nil {
		t.Fatal("bind authentic reader to router", err)
	}
	fetch := func() enrollment.LocalTrialDeliveryResult {
		t.Helper()
		got, err := router.DeliverLocalTrial(t.Context(), d.request, f.now())
		t.Cleanup(func() { clear(got.Candidate) })
		if err != nil || got.Review.AdmissionID != x.id || got.Review.AdminIntentHash != d.request.AdminIntentHash ||
			got.Review.PreviewHash != f.request.PreviewHash || got.Trial != d.approval.Trial || got.Permit != d.permit ||
			got.UntilMs <= f.now().UnixMilli() || got.UntilMs > min(d.request.UntilMs, got.Trial.TrialUntilMs) ||
			localtrial.MatchCompiledCandidate(got.Trial, got.Candidate) != nil {
			t.Fatal("expected the original admission, permit and compiled candidate", err)
		}
		d.check(t)
		return got
	}
	first, second := fetch(), fetch()
	if first.Review != second.Review || !bytes.Equal(first.Candidate, second.Candidate) ||
		!maps.Equal(before, trialProtocolCounts(t)) {
		t.Fatal("cold reread changed evidence, candidate or business state")
	}
	clear(first.Candidate)
	if localtrial.MatchCompiledCandidate(second.Trial, second.Candidate) != nil {
		t.Fatal("cold readers shared candidate bytes")
	}
}

func TestLocalTrialReaderFactoryRejectsChangedOwnersAndEpoch(t *testing.T) {
	d := newTrialDeliveryCase(t)
	d.issue(t)
	x, f := d.x, d.x.f
	in := trialReaderInputsFor(x)
	before := trialProtocolCounts(t)
	refuse := func(ctx context.Context, bad trialReaderInputs) {
		t.Helper()
		if open, err := bad.install(ctx); err != enrollment.ErrDenied || open != nil {
			t.Fatal("accepted a missing or foreign installation owner")
		}
	}
	refuse(t.Context(), in)
	enableTrialReady(t, f.control)
	dead, cancel := context.WithCancel(t.Context())
	cancel()
	refuse(dead, in)
	other := identity.Hash([]byte("synthetic other admission"))
	for _, alter := range []func(*trialReaderInputs){
		func(p *trialReaderInputs) { control := *p.control; p.control = &control },
		func(p *trialReaderInputs) { p.publisher = p.control.Store },
		func(p *trialReaderInputs) { p.publisher = &enrollment.Store{DB: fixtureSigner} },
		func(p *trialReaderInputs) { p.sources = &catalog.Store{DB: fixtureSigner} },
		func(p *trialReaderInputs) { source := *p.sources; source.DB = p.control.Store.DB; p.sources = &source },
		func(p *trialReaderInputs) {
			publisher, source := *p.publisher, *p.sources
			publisher.DB, source.DB = fixtureOwner, fixtureOwner
			p.publisher, p.sources = &publisher, &source
		},
		func(p *trialReaderInputs) { p.client = &LocalTrialBaselineClient{} },
		func(p *trialReaderInputs) { p.scope.AdmissionID = x.id },
	} {
		bad := in
		alter(&bad)
		refuse(t.Context(), bad)
	}
	open := in.factory(t)
	denyOpen := func(ctx context.Context, id string) {
		t.Helper()
		if got, err := open(ctx, id); err != enrollment.ErrDenied || got != nil {
			t.Fatal("accepted stale authority or invalid locator")
		}
	}
	denyOpen(dead, x.id)
	denyOpen(t.Context(), "")
	denyOpen(t.Context(), x.id[:42]+"!")
	denyRead := func(reader *LocalTrialDelivery) {
		t.Helper()
		got, err := reader.DeliverLocalTrial(t.Context(), d.request, f.now())
		checkTrialRouterDenial(t, got, err)
	}
	denyRead(openTrialReader(t, open, other))
	// Well-formed inputs still have to match the original admission,
	// installed service, retained clock and both signed records.
	foreign, err := enrollment.NewStore(fixtureSigner, bytes.Repeat([]byte{92}, 32))
	if err != nil {
		t.Fatal("construct synthetic foreign publisher", err)
	}
	for _, alter := range []func(*trialReaderInputs){
		func(p *trialReaderInputs) { p.publisher = foreign },
		func(p *trialReaderInputs) { p.scope.ServiceAuthority = other },
		func(p *trialReaderInputs) {
			otherClock := trialClockPolicyForTest(p.scope.ClockVersion+1, p.scope.TrialMs, p.scope.ReserveMs)
			p.scope.ClockVersion, p.scope.ClockPolicyHash = otherClock.version, otherClock.hash
		},
		func(p *trialReaderInputs) {
			p.config = map[string]*ecdsa.PublicKey{"joined-config": &trialOwnerKey(t).PublicKey}
		},
		func(p *trialReaderInputs) {
			p.policy = map[string]*ecdsa.PublicKey{"joined-policy": &trialOwnerKey(t).PublicKey}
		},
	} {
		bad := in
		alter(&bad)
		denyRead(openTrialReader(t, bad.factory(t), x.id))
	}
	reader := openTrialReader(t, open, x.id)
	d.fetch(t, reader)
	publisher := in.publisher.DB
	in.publisher.DB = f.control.Store.DB
	denyOpen(t.Context(), x.id)
	denyRead(reader)
	in.publisher.DB = publisher
	endpoint := in.client.endpoint
	in.client.endpoint = ""
	denyOpen(t.Context(), x.id)
	denyRead(reader)
	in.client.endpoint = endpoint
	enableTrialReady(t, f.control)
	denyOpen(t.Context(), x.id)
	denyRead(reader)
	open = in.factory(t)
	reader = openTrialReader(t, open, x.id)
	d.fetch(t, reader)
	f.head.Add(1)
	denyRead(reader)
	denyRead(openTrialReader(t, open, x.id))
	d.check(t)
	if !maps.Equal(before, trialProtocolCounts(t)) {
		t.Fatal("rejected owners changed business state")
	}
}

func TestLocalTrialReaderFactoryNeverCreatesClockOrPermit(t *testing.T) {
	x := newAuthenticatedTrialPolicyFixture(t)
	f := x.f
	enableTrialReady(t, f.control)
	before := trialProtocolCounts(t)
	open := trialReaderInputsFor(x).factory(t)
	reader := openTrialReader(t, open, x.id)
	if got, err := reader.current(t.Context(), x.id, f.now()); err == nil || got != (LocalTrialPolicySnapshot{}) {
		t.Fatal("missing clock or projection was accepted")
	}
	x.check(t, 0, 0, 0)
	if !maps.Equal(before, trialProtocolCounts(t)) {
		t.Fatal("reader backfilled missing custody")
	}
	d := trialDeliveryFromPolicy(t, x)
	before = trialProtocolCounts(t)
	reader = openTrialReader(t, open, x.id)
	got, err := reader.DeliverLocalTrial(t.Context(), d.request, f.now())
	checkTrialRouterDenial(t, got, err)
	if reader.projection() == nil || !maps.Equal(before, trialProtocolCounts(t)) {
		t.Fatal("missing permit was not checked against the existing CONFIG approval")
	}
	d.check(t)
	d.issue(t)
	d.fetch(t, openTrialReader(t, open, x.id))
	d.check(t)
}
