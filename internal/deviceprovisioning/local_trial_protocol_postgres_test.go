//go:build postgres

package deviceprovisioning

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/catalog"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
)

func trialProtocolCounts(t *testing.T) map[string]int {
	t.Helper()
	counts := operationVersionBusinessCounts(t)
	for _, table := range []string{"catalog_acl", "catalog_audit", "catalog_proofs", "identity_replays",
		"managed_local_trial_witnesses", "managed_local_trial_admissions", "managed_local_trial_admission_proofs",
		"managed_local_trial_clocks"} {
		var n int
		if err := fixtureOwner.QueryRow("SELECT count(*) FROM " + table).Scan(&n); err != nil {
			t.Fatal("read fixture counts", err)
		}
		counts[table] = n
	}
	return counts
}

func TestLocalTrialProtocolAuthenticatedReadHasNoEffects(t *testing.T) {
	f := newTrialAdmissionFixture(t)
	c := f.control
	c.ConfigurationRequestVersion = 2
	f.n.f.v.p.AuthTime = f.n.f.now.Add(-time.Hour).Unix()
	before := trialProtocolCounts(t)
	headCalls := 0
	c.LocalTrialAdmission.head = func(ctx context.Context) (int64, error) {
		headCalls++
		return f.epoch(ctx)
	}
	call := func(body string) ([]byte, string, string) {
		t.Helper()
		return configurationCall(t, f.n, c, "configuration.protocol.get", identity.Hash([]byte("discovery/"+body)), json.RawMessage(body))
	}
	read := func(body, want string) {
		t.Helper()
		raw, access, proof := call(body)
		got, err := c.Dispatch(t.Context(), access, proof, raw, f.n.f.now)
		result, ok := got.(ConfigurationProtocol)
		wire, marshalErr := json.Marshal(result)
		if err != nil || !ok || marshalErr != nil || string(wire) != want {
			t.Fatal("unexpected authenticated declaration")
		}
	}
	read(trialProtocolOptIn, trialProtocolV2)
	if headCalls != 0 || c.EnableLocalTrialPreflight(t.Context()) != nil || headCalls != 1 {
		t.Fatal("owner must check the installed head during startup only")
	}
	read("{}", trialProtocolV2)
	read(trialProtocolOptIn, trialProtocolWire)
	read(`{"includeLocalTrialPreflight":true,"includePublicationComment":true}`,
		strings.Replace(trialProtocolWire, `"localTrialPreflight"`, `"publicationComment":true,"localTrialPreflight"`, 1))

	for _, kind := range []string{"foreign", "corrupt", "body", "scope", "false", "null", "duplicate"} {
		body := trialProtocolOptIn
		switch kind {
		case "false", "null":
			body = `{"includeLocalTrialPreflight":` + kind + `}`
		case "duplicate":
			body = `{"includeLocalTrialPreflight":true,"includeLocalTrialPreflight":true}`
		}
		raw, access, proof := call(body)
		old := f.n.f.v.p
		switch kind {
		case "foreign":
			proof = signed(t, f.n.f.phone, c.Origin+"/v1/control/action", access, "", raw, f.n.f.now)
		case "corrupt":
			proof += "!"
		case "body":
			raw = append(raw, ' ')
		case "scope":
			f.n.f.v.p.Scope = "openid"
		}
		_, err := c.Dispatch(t.Context(), access, proof, raw, f.n.f.now)
		f.n.f.v.p = old
		if !errors.Is(err, enrollment.ErrDenied) {
			t.Fatal("request accepted", kind)
		}
	}
	// The separate admission operation still requires fresh MFA. Exercise the
	// same control with the fixture's signed canonical admission envelope.
	req := f.controlRequest(t, f.request, f.requestID)
	defer req.Body.Close()
	raw, err := io.ReadAll(req.Body)
	if err != nil {
		t.Fatal("fixture admission body")
	}
	if _, err = c.Dispatch(t.Context(), token, req.Header.Get("DPoP"), raw, f.now()); !errors.Is(err, catalog.ErrReauthentication) {
		t.Fatal("eligibility promoted the admission principal")
	}
	if headCalls != 1 || !maps.Equal(before, trialProtocolCounts(t)) {
		t.Fatal("protocol read consulted the admission head or created a business effect")
	}
}

func TestLocalTrialProtocolBindsExactInstallation(t *testing.T) {
	f := newTrialAdmissionFixture(t)
	c := f.control
	c.ConfigurationRequestVersion = 2
	group := catalog.VerifierGroup{f.n.f.v}
	c.Verifier = group
	admission := c.LocalTrialAdmission
	store := c.Store
	db := store.DB
	before := trialProtocolCounts(t)
	other, err := enrollment.NewStore(db, bytes.Repeat([]byte{92}, 32))
	if err != nil {
		t.Fatal("second fixture store")
	}
	expect := func(control *ConfigurationControl, want string) {
		t.Helper()
		result, err := control.protocolInformation(t.Context(), json.RawMessage(trialProtocolOptIn), f.now().Unix()+60, f.now)
		wire, marshalErr := json.Marshal(result)
		if err != nil || marshalErr != nil || string(wire) != want {
			t.Fatal("declaration crossed an installation boundary")
		}
	}
	if err = c.EnableLocalTrialPreflight(t.Context()); err != nil {
		t.Fatal("restricted owner startup", err)
	}
	expect(c, trialProtocolWire)
	// The admitted control receipt may expire while the installed identity
	// is being checked. Return no declaration at the original cutoff.
	now := f.now()
	clockReads := 0
	late, err := c.protocolInformation(t.Context(), json.RawMessage(trialProtocolOptIn), now.Unix()+1, func() time.Time {
		clockReads++
		if clockReads == 3 {
			return now.Add(time.Second)
		}
		return now
	})
	if !errors.Is(err, enrollment.ErrDenied) || late != (ConfigurationProtocol{}) {
		t.Fatal("expired declaration returned")
	}
	copyControl := *c
	expect(&copyControl, trialProtocolV2)
	copyAdmission := *admission
	c.LocalTrialAdmission = &copyAdmission
	expect(c, trialProtocolV2)
	c.LocalTrialAdmission = admission
	c.Store = other
	expect(c, trialProtocolV2)
	c.Store = store
	group[0] = &verifier{p: f.n.f.v.p}
	expect(c, trialProtocolV2)
	group[0] = f.n.f.v
	c.Origin = "https://other.example.invalid"
	expect(c, trialProtocolV2)
	c.Origin = copyControl.Origin
	c.AssuranceACR = "urn:fixture:changed"
	expect(c, trialProtocolV2)
	c.AssuranceACR = copyControl.AssuranceACR
	for id, key := range admission.roots {
		admission.roots[id] = &f.n.f.phone.PublicKey
		expect(c, trialProtocolV2)
		admission.roots[id] = key
		break
	}
	expect(c, trialProtocolWire)

	// A refused startup must clear the old declaration, even if the invalid
	// configuration is subsequently restored. No provider is consulted on read.
	for _, kind := range []string{"default", "v1", "store", "db", "role", "admission", "head", "epoch", "roots",
		"key", "origin", "fragment", "acr", "space", "length", "verifier", "cancel"} {
		ctx, cancel := context.WithCancel(t.Context())
		switch kind {
		case "default":
			c.ConfigurationRequestVersion = 0
		case "v1":
			c.ConfigurationRequestVersion = 1
		case "store":
			c.Store = nil
		case "db":
			c.Store.DB = fixtureOwner
		case "role":
			c.Store.DB, admission.db = fixtureOwner, fixtureOwner
		case "admission":
			c.LocalTrialAdmission = nil
		case "head":
			admission.head = nil
		case "epoch":
			f.head.Store(0)
		case "roots":
			admission.roots = nil
		case "key":
			admission.roots = map[string]*ecdsa.PublicKey{"fixture": nil}
		case "origin":
			c.Origin = "http://control.example.invalid"
		case "fragment":
			c.Origin += "#"
		case "acr":
			c.AssuranceACR = ""
		case "space":
			c.AssuranceACR += " "
		case "length":
			c.AssuranceACR = strings.Repeat("x", 129)
		case "verifier":
			c.Verifier = catalog.VerifierGroup{(*verifier)(nil)}
		case "cancel":
			cancel()
		}
		if kind == "v1" || kind == "default" {
			expect(c, trialProtocolV1)
		} else if kind == "epoch" || kind == "cancel" {
			// No head polling or knowledge of a later startup's context on read.
			expect(c, trialProtocolWire)
		} else {
			expect(c, trialProtocolV2)
		}
		err = c.EnableLocalTrialPreflight(ctx)
		cancel()
		store.DB = db
		*admission = copyAdmission
		f.head.Store(7)
		declared := c.localTrialPreflight
		*c = copyControl
		c.localTrialPreflight = declared
		if !errors.Is(err, enrollment.ErrDenied) {
			t.Fatal("unsafe installation enabled", kind)
		}
		expect(c, trialProtocolV2)
		c.localTrialPreflight = copyControl.localTrialPreflight
	}
	if !maps.Equal(before, trialProtocolCounts(t)) {
		t.Fatal("owner startup changed durable state")
	}
}

func TestLocalTrialLaunchProtocolBindsInstalledStages(t *testing.T) {
	f := newTrialAdmissionFixture(t)
	c := f.control
	c.ConfigurationRequestVersion = 2
	f.n.f.v.p.AuthTime = f.n.f.now.Add(-time.Hour).Unix()
	before := trialProtocolCounts(t)
	headCalls := 0
	c.LocalTrialAdmission.head = func(ctx context.Context) (int64, error) {
		headCalls++
		return f.epoch(ctx)
	}
	read := func(owner *ConfigurationControl, body, want string) {
		t.Helper()
		got, err := owner.protocolInformation(t.Context(), json.RawMessage(body), f.now().Unix()+60, f.now)
		wire, marshalErr := json.Marshal(got)
		if err != nil || marshalErr != nil || string(wire) != want {
			t.Fatal("unexpected protocol binding")
		}
	}
	if c.EnableLocalTrialPreflight(t.Context()) != nil || !errors.Is(c.EnableLocalTrialLaunch(t.Context()), enrollment.ErrDenied) {
		t.Fatal("preflight alone enabled launch")
	}
	config, policy := &preparationStub{}, &preparationStub{}
	if c.InstallLocalTrialPreparation(config, policy) != nil {
		t.Fatal("install distinct stages")
	}
	read(c, trialLaunchOptIn, trialProtocolV2)
	if c.EnableLocalTrialLaunch(t.Context()) != nil {
		t.Fatal("launch opt-in rejected")
	}
	read(c, "{}", trialProtocolV2)
	read(c, trialProtocolOptIn, trialProtocolWire)
	read(c, trialLaunchOptIn, trialLaunchWire)

	// A protocol read authenticates the exact request but cannot promote MFA.
	raw, access, proof := configurationCall(t, f.n, c, "configuration.protocol.get", identity.Hash([]byte("launch-read")), json.RawMessage(trialLaunchOptIn))
	if _, err := c.Dispatch(t.Context(), access, proof, append(bytes.Clone(raw), ' '), f.n.f.now); !errors.Is(err, enrollment.ErrDenied) {
		t.Fatal("proof accepted for a changed request")
	}
	got, err := c.Dispatch(t.Context(), access, proof, raw, f.n.f.now)
	wire, marshalErr := json.Marshal(got)
	if err != nil || marshalErr != nil || string(wire) != trialLaunchWire {
		t.Fatal("authenticated launch declaration unavailable")
	}
	req := f.controlRequest(t, f.request, f.requestID)
	defer req.Body.Close()
	admission, err := io.ReadAll(req.Body)
	if err != nil {
		t.Fatal("admission fixture")
	}
	if _, err = c.Dispatch(t.Context(), token, req.Header.Get("DPoP"), admission, f.now()); !errors.Is(err, catalog.ErrReauthentication) {
		t.Fatal("launch read promoted the admission principal")
	}

	copyControl := *c
	read(&copyControl, trialLaunchOptIn, trialProtocolV2)
	installed := c.localTrialPreparation
	copied := *installed
	c.localTrialPreparation = &copied
	read(c, trialLaunchOptIn, trialProtocolV2)
	c.localTrialPreparation = installed
	for _, stage := range []LocalTrialPreparationStage{nil, (*preparationStub)(nil), nonPointerStage(1), policy, &preparationStub{}} {
		installed.config = stage
		read(c, trialLaunchOptIn, trialProtocolV2)
	}
	installed.config = config
	installed.policy = &preparationStub{}
	read(c, trialLaunchOptIn, trialProtocolV2)
	installed.policy = policy
	installed.config, installed.policy = policy, config
	read(c, trialLaunchOptIn, trialProtocolV2)
	*installed = copied
	c.LocalTrialAdmission = nil
	read(c, trialLaunchOptIn, trialProtocolV2)
	c.LocalTrialAdmission = copyControl.LocalTrialAdmission
	read(c, trialLaunchOptIn, trialLaunchWire)

	now := f.now()
	clockReads := 0
	late, err := c.protocolInformation(t.Context(), json.RawMessage(trialLaunchOptIn), now.Unix()+1, func() time.Time {
		clockReads++
		if clockReads == 3 {
			return now.Add(time.Second)
		}
		return now
	})
	if !errors.Is(err, enrollment.ErrDenied) || late != (ConfigurationProtocol{}) {
		t.Fatal("expired launch receipt")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if !errors.Is(c.EnableLocalTrialLaunch(ctx), enrollment.ErrDenied) {
		t.Fatal("canceled declaration accepted")
	}
	read(c, trialLaunchOptIn, trialProtocolV2)
	read(c, trialProtocolOptIn, trialProtocolWire)
	if c.EnableLocalTrialLaunch(t.Context()) != nil || headCalls != 1 || c.EnableLocalTrialPreflight(t.Context()) != nil {
		t.Fatal("unexpected installation head read")
	}
	read(c, trialLaunchOptIn, trialProtocolV2)
	if !errors.Is(c.EnableLocalTrialLaunch(t.Context()), enrollment.ErrDenied) || headCalls != 2 ||
		config.calls != 0 || policy.calls != 0 || !maps.Equal(before, trialProtocolCounts(t)) {
		t.Fatal("preflight rebound existing preparation or discovery acquired authority")
	}
}
