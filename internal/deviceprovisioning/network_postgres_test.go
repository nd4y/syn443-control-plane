//go:build postgres

package deviceprovisioning

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/catalog"
	"github.com/nd4y/syn443-control-plane/internal/configuration"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/nd4y/syn443-control-plane/internal/subscriptions"
)

type networkLayersFunc func(context.Context, enrollment.ConfigurationTarget, time.Time) (*ApprovedNetworkLayers, error)

func (f networkLayersFunc) PrepareLayers(ctx context.Context, target enrollment.ConfigurationTarget, now time.Time) (*ApprovedNetworkLayers, error) {
	return f(ctx, target, now)
}

type networkFenceFunc func(context.Context, *sql.Tx, time.Time) error

func (f networkFenceFunc) Lock(ctx context.Context, tx *sql.Tx, now time.Time) error {
	return f(ctx, tx, now)
}

type networkFixture struct {
	f           *fixture
	api         *catalog.Store
	actor       catalog.Actor
	source      catalog.Source
	ref         configuration.ProfileReference
	authority   *NetworkAuthority
	target      enrollment.ConfigurationTarget
	approved    *ApprovedNetworkLayers
	publisher   enrollment.Publisher
	claim       invitation.ClaimState
	deviceStore *enrollment.Store
}

func newNetworkFixture(t *testing.T) networkFixture {
	t.Helper()
	return networkFixtureWithGrant(t, newFixture(t))
}

func networkFixtureWithGrant(t *testing.T, f *fixture) networkFixture {
	t.Helper()
	return networkFixtureWithSource(t, f, "http://proxy.example.invalid:443")
}

func networkFixtureWithSource(t *testing.T, f *fixture, profile string) networkFixture {
	t.Helper()
	bridge, _, deviceStore := f.bridge(t)
	state := f.approved(t)
	preparing := invitationStage(t.Context())
	if e := bridge.Prepare(preparing, f.now); e != nil {
		observeInvitationStage(t, preparing, "prepare", e)
		t.Fatal(e)
	}
	reviewing := invitationStage(t.Context())
	ready, e := f.signer.Ready(reviewing, state.ID, f.verification(), f.now)
	if e != nil {
		observeInvitationStage(t, reviewing, "ready", e)
		t.Fatal(e)
	}
	if ready.Device == "" {
		observeInvitationStage(t, preparing, "prepare", invitation.ErrUnavailable)
		t.Fatal("invitation fixture did not bind a device")
	}
	key := bytes.Repeat([]byte{81}, 32)
	api, e := catalog.NewStore(fixtureControl, key)
	if e != nil {
		t.Fatal(e)
	}
	worker, e := catalog.NewStore(fixtureSourceWorker, key)
	if e != nil {
		t.Fatal(e)
	}
	reader, e := catalog.NewStore(fixtureSigner, key)
	if e != nil {
		t.Fatal(e)
	}
	actor := catalog.Actor{ID: identity.Hash([]byte(f.v.p.Issuer + "\x00" + f.v.p.Subject)), SessionUntil: f.now.Unix() + 7200, MFAUntil: f.now.Unix() + 300}
	source, e := api.PutSource(context.Background(), actor, catalog.Source{ID: "source-a", Owner: f.owner, Name: "Synthetic source", Mode: "manual", Format: "uri", Enabled: true, ValidUntil: f.now.Unix() + 7200, RefreshSeconds: 3600, MaxStaleSeconds: 3600, NetworkModes: []string{"wifi"}}, catalog.SecretPatch{Operation: "keep"}, "create-network", f.now)
	if e != nil {
		t.Fatal(e)
	}
	job, e := api.Queue(context.Background(), actor, source.ID, source.Revision, "import-network", []byte(profile), f.now)
	if e != nil {
		t.Fatal(e)
	}
	claimed, e := worker.Claim(context.Background(), f.now)
	if e != nil || claimed.ID != job.ID {
		t.Fatal("source job", e)
	}
	input, salt, _, raw, e := worker.JobInput(context.Background(), claimed, f.now)
	if e != nil {
		t.Fatal(e)
	}
	profiles, e := subscriptions.Import(input.ID, salt, input.Format, raw)
	if e != nil {
		t.Fatal(e)
	}
	snapshot, e := worker.Complete(context.Background(), claimed, profiles, subscriptions.Quota{}, subscriptions.Cache{}, f.now)
	if e != nil || snapshot.State != "active" {
		t.Fatal("working source", e)
	}
	ref := configuration.ProfileReference{SourceID: source.ID, ProfileID: profiles[0].ID}
	plan := configuration.NetworkPlan{SchemaVersion: 1,
		Graph:      configuration.Graph{Profiles: map[string]configuration.ProfileReference{"proxy": ref, "alias": ref}, Chains: map[string]configuration.Chain{}, Balancers: map[string]configuration.Balancer{}, Final: "proxy"},
		Network:    configuration.NetworkSettings{SchemaVersion: 1, RequiredNetworks: []string{"tcp"}, DNSFinal: "system", DNSStrategy: "prefer_ipv4"},
		Activation: policy.Gate{TimeoutSeconds: 30, Checks: []policy.Check{{ID: "internet", Type: "https_204", Target: "https://health.example.invalid/generate_204", Required: true}}}}
	object, _ := json.Marshal(plan)
	var fields map[string]json.RawMessage
	if json.Unmarshal(object, &fields) != nil {
		t.Fatal("plan fixture")
	}
	changes := []configuration.Change{}
	for _, name := range []string{"schemaVersion", "graph", "network", "activation"} {
		changes = append(changes, configuration.Change{Path: "/" + name, Operation: "set", Value: fields[name]})
	}
	target := enrollment.ConfigurationTarget{Device: ready.Device, Owner: ready.Owner, Thumbprint: ready.Thumbprint, GrantHash: ready.GrantHash, Capabilities: []string{"engine-config.v1", "tun.lease.v1", "policy.keybound.v2"}}
	approved := &ApprovedNetworkLayers{Target: target, Layers: []configuration.Layer{{ID: "template-a", Kind: "template", Revision: 1, Changes: changes}}, Mode: "wifi", UntilMs: f.now.Add(2 * time.Hour).UnixMilli(), Fence: networkFenceFunc(func(context.Context, *sql.Tx, time.Time) error { return nil })}
	authority := &NetworkAuthority{Sources: reader, Layers: networkLayersFunc(func(_ context.Context, received enrollment.ConfigurationTarget, _ time.Time) (*ApprovedNetworkLayers, error) {
		if !sameNetworkTarget(target, received) {
			t.Fatal("actual publication recipient changed")
		}
		return approved, nil
	})}
	publisher := enrollment.Publisher{Store: bridge.Identity, Verifier: f.v, Grants: bridge.Grants, Key: f.key, KeyID: "fixture-root", Origin: "https://api.example.invalid", InvitationApproval: bridge, Configurations: authority}
	return networkFixture{f: f, api: api, actor: actor, source: source, ref: ref, authority: authority,
		target: target, approved: approved, publisher: publisher, claim: state, deviceStore: deviceStore}
}

func TestSQLNetworkAuthorityCompilesApprovedLayersAuthorizedSnapshotsAndSignsActualDevice(t *testing.T) {
	n := newNetworkFixture(t)
	calls := 0
	n.approved.Fence = networkFenceFunc(func(ctx context.Context, tx *sql.Tx, now time.Time) error {
		calls++
		var owner string
		if e := tx.QueryRowContext(ctx, `SELECT owner FROM identity_devices WHERE id=$1`, n.target.Device).Scan(&owner); e != nil || owner != n.target.Owner {
			t.Fatal("independent transaction/recipient", e)
		}
		return nil
	})
	prepared, e := n.authority.Prepare(context.Background(), n.target, n.f.now)
	if e != nil {
		t.Fatal(e)
	}
	if prepared.UntilMs != n.f.now.Add(time.Hour).UnixMilli() || prepared.SubscriptionExpiresMs != 0 || !bytes.Contains(prepared.EngineConfig, []byte("proxy.example.invalid")) || bytes.Contains(prepared.EngineConfig, []byte("sourceId")) {
		t.Fatal("snapshot lease/compilation boundary")
	}
	if e = n.publisher.RunOnce(context.Background(), n.f.now); e != nil {
		t.Fatal(e)
	}
	var revision int64
	var cipher []byte
	if e = fixtureOwner.QueryRow(`SELECT revision,publication FROM identity_devices WHERE id=$1`, n.target.Device).Scan(&revision, &cipher); e != nil || revision != 1 || calls != 2 {
		t.Fatal("publication/final fences", e, revision, calls)
	}
	plain, e := n.publisher.Store.Open(cipher, "publication/v1/"+n.target.Device+"/"+fmt.Sprint(revision))
	if e != nil {
		t.Fatal(e)
	}
	verified, e := policy.VerifyBound(string(plain), map[string]*ecdsa.PublicKey{"fixture-root": &n.f.key.PublicKey}, n.target.Device, n.target.Thumbprint, n.f.now)
	if e != nil || verified.OfflineUntilMs != prepared.UntilMs {
		t.Fatal("signed policy identity/lease", e)
	}
	raw, _ := base64.RawURLEncoding.DecodeString(verified.EngineConfigB64)
	if !bytes.Equal(raw, prepared.EngineConfig) || verified.Activation.Checks[0].Target != "https://health.example.invalid/generate_204" {
		t.Fatal("publisher substituted template or health")
	}
	var route struct {
		Route struct {
			Final string
			Rules []struct {
				Action, Method string
				Network        []string
			}
		}
	}
	if err := json.Unmarshal(raw, &route); err != nil || route.Route.Final != "proxy" || len(route.Route.Rules) != 1 {
		t.Fatal("signed HTTP default lost its explicit transport boundary", err)
	}
	drop := route.Route.Rules[0]
	if drop.Action != "reject" || drop.Method != "drop" || !slices.Equal(drop.Network, []string{"udp"}) {
		t.Fatal("signed HTTP policy did not drop unmatched UDP")
	}
	// Raw layer, target and snapshot data never appear through default diagnostics.
	if strings.Contains(fmt.Sprintf("%v %#v", n.approved, n.approved), n.target.Device) {
		t.Fatal("approval diagnostics")
	}
	// A no-subscription direct policy still goes through approval and the same
	// independent role guard; absence of sources is not a template fallback.
	n.approved.Layers[0].Changes[1].Value = json.RawMessage(`{"profiles":{},"chains":{},"balancers":{},"final":"direct"}`)
	direct, e := n.authority.Prepare(context.Background(), n.target, n.f.now)
	if e != nil {
		t.Fatal("approved direct config", e)
	}
	tx, e := fixtureSigner.Begin()
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback()
	if direct.SubscriptionExpiresMs != 0 {
		t.Fatal("direct configuration inherited a subscription deadline")
	}
	if e = direct.Fence.Lock(context.Background(), tx, n.f.now); e != nil {
		t.Fatal(e)
	}
}

func TestSQLManagedRouteHealthRequiresAdvertisedDeviceCapability(t *testing.T) {
	n := newNetworkFixture(t)
	n.approved.Layers[0].Changes[2].Value = json.RawMessage(`{
 "schemaVersion":1,"requiredNetworks":["tcp"],"dnsFinal":"system","dnsStrategy":"prefer_ipv4",
 "routeChecks":[{"outbound":"proxy","required":true,"checks":[{"method":"tcp","target":"home.example.invalid:22"}]}]}`)
	n.authority.Layers = networkLayersFunc(func(_ context.Context, received enrollment.ConfigurationTarget, _ time.Time) (*ApprovedNetworkLayers, error) {
		approved := *n.approved
		approved.Target = received
		return &approved, nil
	})
	ctx := context.Background()
	if _, err := n.authority.Prepare(ctx, n.target, n.f.now); !errors.Is(err, enrollment.ErrDenied) {
		t.Fatal("checks published to a client without declared support", err)
	}
	target := n.target
	target.Capabilities = append(append([]string{}, target.Capabilities...), "route.health.v1")
	prepared, err := n.authority.Prepare(ctx, target, n.f.now)
	if err != nil || prepared == nil || !slices.Contains(prepared.RequiredCapabilities, "route.health.v1") {
		t.Fatal("route checks or capability missing from prepared policy", err)
	}
	var engine struct {
		Checks []configuration.OutboundCheckPlan `json:"route_checks"`
	}
	if err := json.Unmarshal(prepared.EngineConfig, &engine); err != nil || len(engine.Checks) != 1 ||
		engine.Checks[0].Outbound != "proxy" || !engine.Checks[0].Required ||
		len(engine.Checks[0].Checks) != 1 || engine.Checks[0].Checks[0].Target != "home.example.invalid:22" {
		t.Fatal("per-outbound health checks were changed before signing", err)
	}
	n.approved.Layers[0].Changes[2].Value = json.RawMessage(`{
 "schemaVersion":1,"requiredNetworks":["tcp"],"dnsFinal":"system","dnsStrategy":"prefer_ipv4",
 "routeChecks":[{"outbound":"proxy","required":true,"checks":[{"method":"https_exit_ip","target":"https://health.example.invalid/address","expected_ip":"192.0.2.9"}]}]}`)
	if _, err := n.authority.Prepare(ctx, target, n.f.now); !errors.Is(err, enrollment.ErrDenied) {
		t.Fatal("egress proof offered to a route-health-only client", err)
	}
	target.Capabilities = append(target.Capabilities, policy.RouteExitIP)
	prepared, err = n.authority.Prepare(ctx, target, n.f.now)
	if err != nil || prepared == nil || !slices.Contains(prepared.RequiredCapabilities, policy.RouteExitIP) {
		t.Fatal("capability was not required for the delivered check", err)
	}
	if err := json.Unmarshal(prepared.EngineConfig, &engine); err != nil || len(engine.Checks) != 1 ||
		len(engine.Checks[0].Checks) != 1 || engine.Checks[0].Checks[0].ExpectedIP != "192.0.2.9" {
		t.Fatal("signed plan lost the expected address", err)
	}
}

func TestSQLInternalFailoverCannotUseProfilesApprovedForAnotherMode(t *testing.T) {
	n := newNetworkFixture(t)
	n.authority.Layers = networkLayersFunc(func(_ context.Context, received enrollment.ConfigurationTarget, _ time.Time) (*ApprovedNetworkLayers, error) {
		approved := *n.approved
		approved.Target = received
		return &approved, nil
	})
	var graph configuration.Graph
	changes := n.approved.Layers[0].Changes
	if err := json.Unmarshal(changes[1].Value, &graph); err != nil {
		t.Fatal(err)
	}
	graph.Balancers["internal"] = configuration.Balancer{Type: "selector", Members: []string{"proxy", "alias"}, Default: "proxy"}
	changes[1].Value, _ = json.Marshal(graph)
	changes[2].Value = json.RawMessage(`{"schemaVersion":1,"requiredNetworks":["tcp"],"dnsFinal":"system","dnsStrategy":"prefer_ipv4",
 "rules":[{"id":"internal-rule","match":{"domains":["home.example.invalid"]},"networks":["tcp"],"action":"route","outbound":"internal"}],
 "routeFailover":{"selector":"internal","networkMode":"wifi","intent":"INTERNAL"},
 "routeChecks":[
   {"outbound":"internal","required":true,"checks":[{"method":"tcp","target":"home.example.invalid:22"}]},
   {"outbound":"proxy","required":false,"checks":[{"method":"tcp","target":"home.example.invalid:22"}]},
   {"outbound":"alias","required":false,"checks":[{"method":"tcp","target":"home.example.invalid:22"}]}
 ]}`)
	target := n.target
	target.Capabilities = append(append([]string{}, target.Capabilities...), "route.health.v1", "route.failover.v1")
	ctx := context.Background()
	n.approved.Mode = "cellular"
	if _, err := n.authority.Prepare(ctx, target, n.f.now); !errors.Is(err, enrollment.ErrDenied) {
		t.Fatal("non-Wi-Fi source approval leaked into a Wi-Fi failover policy", err)
	}
	n.approved.Mode = "wifi"
	prepared, err := n.authority.Prepare(ctx, target, n.f.now)
	if err != nil || prepared == nil || !slices.Contains(prepared.RequiredCapabilities, "route.failover.v1") {
		t.Fatal("matching mode failed to prepare", err)
	}
	if slices.Contains(prepared.RequiredCapabilities, policy.ReserveProbeCooldown) {
		t.Fatal("existing approved configuration unexpectedly opted in")
	}
	changes[2].Value = bytes.Replace(changes[2].Value, []byte(`"intent":"INTERNAL"`),
		[]byte(`"intent":"INTERNAL","probeCooldown":true`), 1)
	if _, err = n.authority.Prepare(ctx, target, n.f.now); !errors.Is(err, enrollment.ErrDenied) {
		t.Fatal("an old client could enter the explicit rollout", err)
	}
	target.Capabilities = append(target.Capabilities, policy.ReserveProbeCooldown)
	candidate, err := n.authority.Prepare(ctx, target, n.f.now)
	if err != nil || candidate == nil || !slices.Contains(candidate.RequiredCapabilities, policy.ReserveProbeCooldown) ||
		!bytes.Equal(candidate.EngineConfig, prepared.EngineConfig) {
		t.Fatal("the signed opt-in must not change the proxy graph", err)
	}
	replaceRollout := func(points string) {
		changes[2].Value = bytes.Replace(changes[2].Value, []byte(`"probeCooldown":true`),
			[]byte(`"probeCooldown":true,"probeCooldownRollout":{"id":"fixture-rollout","basisPoints":`+points+`}`), 1)
	}
	explicit := bytes.Clone(changes[2].Value)
	replaceRollout("0")
	stopped, err := n.authority.Prepare(ctx, target, n.f.now)
	if err != nil || stopped == nil || slices.Contains(stopped.RequiredCapabilities, policy.ReserveProbeCooldown) ||
		!bytes.Equal(stopped.EngineConfig, candidate.EngineConfig) {
		t.Fatal("zero-percent rollout must prepare the same graph without opt-in", err)
	}
	changes[2].Value = explicit
	replaceRollout("10000")
	old := target
	old.Capabilities = append([]string(nil), target.Capabilities[:len(target.Capabilities)-1]...)
	control, err := n.authority.Prepare(ctx, old, n.f.now)
	if err != nil || control == nil || slices.Contains(control.RequiredCapabilities, policy.ReserveProbeCooldown) {
		t.Fatal("incompatible device did not retain the baseline in percentage rollout", err)
	}
	all, err := n.authority.Prepare(ctx, target, n.f.now)
	if err != nil || all == nil || !slices.Contains(all.RequiredCapabilities, policy.ReserveProbeCooldown) {
		t.Fatal("eligible device did not enter full rollout", err)
	}
	changes[2].Value = bytes.Replace(explicit, []byte(`"probeCooldown":true`),
		[]byte(`"decisionRevision":"m4-confirmed-v1"`), 1)
	if _, err = n.authority.Prepare(ctx, old, n.f.now); !errors.Is(err, enrollment.ErrDenied) {
		t.Fatal("old device entered explicit algorithm assignment", err)
	}
	target.Capabilities = append(target.Capabilities, policy.RouteDecision)
	selected, err := n.authority.Prepare(ctx, target, n.f.now)
	if err != nil || selected == nil || selected.AlgorithmRevision != policy.ConfirmedFailoverAlgorithm ||
		!slices.Contains(selected.RequiredCapabilities, policy.RouteDecision) ||
		!bytes.Equal(selected.EngineConfig, prepared.EngineConfig) {
		t.Fatal("supported device did not receive the algorithm with the original graph", err)
	}
	explicitDecision := bytes.Clone(changes[2].Value)
	t.Run("measurements_follow_approved_program_and_actual_cohort", func(t *testing.T) {
		oldApproved := *n.approved
		t.Cleanup(func() { *n.approved = oldApproved; changes[2].Value = explicitDecision })
		n.approved.Source = enrollment.ConfigurationSource{Revision: 1, Hash: strings.Repeat("a", 64)}
		n.approved.approvalKind, n.approved.approvalID = "device", target.Device
		compatible := target
		compatible.Capabilities = append(slices.Clone(target.Capabilities), policy.DecisionBundleCapability)
		prepare := func(device enrollment.ConfigurationTarget, revision, confirmations int, rollout string) *enrollment.PreparedConfiguration {
			t.Helper()
			const selector = `"decisionRevision":"m4-confirmed-v1"`
			program := fmt.Sprintf(`,"decisionProgram":{"revision":%d,"confirmations":%d,"minSwitchIntervalMs":120000}`, revision, confirmations)
			changes[2].Value = bytes.Replace(explicitDecision, []byte(selector), []byte(selector+program+rollout), 1)
			got, err := n.authority.Prepare(ctx, device, n.f.now)
			if err != nil {
				t.Fatal(err)
			}
			return got
		}
		direct := prepare(compatible, 7, 4, "")
		n.approved.Source = enrollment.ConfigurationSource{Revision: 2, Hash: strings.Repeat("b", 64)}
		next := prepare(compatible, 8, 5, "")
		if len(direct.MeasurementContext) != 64 || next.MeasurementContext != direct.MeasurementContext ||
			next.DecisionProgram == nil || next.DecisionProgram.Revision != 8 || next.DecisionProgram.Confirmations != 5 {
			t.Fatal("threshold-only revision lost compatible observations or changed the program sent for signing")
		}
		rollout := `,"decisionRollout":{"id":"fixture-program","basisPoints":10000}`
		treatment := prepare(compatible, 8, 5, rollout)
		another := prepare(compatible, 8, 5, strings.Replace(rollout, "fixture-program", "fixture-second", 1))
		if treatment.MeasurementContext == "" || another.MeasurementContext == "" || treatment.MeasurementContext == direct.MeasurementContext ||
			treatment.MeasurementContext == another.MeasurementContext || !bytes.Equal(direct.EngineConfig, treatment.EngineConfig) {
			t.Fatal("different assignments with identical engine bytes shared a scope")
		}
		for _, got := range []*enrollment.PreparedConfiguration{
			prepare(target, 8, 5, rollout),
			prepare(compatible, 8, 5, strings.Replace(rollout, "10000", "0", 1)),
			prepare(compatible, 8, 5, strings.Replace(rollout, "10000", `10000,"controlBasisPoints":10000`, 1)),
			prepare(compatible, 8, 5, strings.Replace(rollout, "10000", `10000,"paused":true`, 1)),
		} {
			if got.DecisionProgram != nil || got.MeasurementContext != "" {
				t.Fatal("baseline or unsupported device received a treatment scope")
			}
		}
		n.approved.approvalKind, n.approved.approvalID = "group", "fixture-group"
		if prepare(compatible, 8, 5, rollout).MeasurementContext == treatment.MeasurementContext {
			t.Fatal("approval target change was ignored")
		}
		n.approved.approvalID = ""
		if prepare(compatible, 8, 5, rollout).MeasurementContext != "" {
			t.Fatal("missing assignment lineage granted a scope")
		}
	})
	t.Run("program_requires_negotiated_capability_and_rollout", func(t *testing.T) {
		defer func() { changes[2].Value = explicitDecision }()
		const decision = `"decisionRevision":"m4-confirmed-v1"`
		const program = decision + `,"decisionProgram":{"revision":7,"confirmations":4,"minSwitchIntervalMs":120000}`
		changes[2].Value = bytes.Replace(explicitDecision, []byte(decision), []byte(program), 1)
		if _, err := n.authority.Prepare(ctx, target, n.f.now); !errors.Is(err, enrollment.ErrDenied) {
			t.Fatal("explicit assignment requires compatible evaluator", err)
		}
		compatible := target
		compatible.Capabilities = append(slices.Clone(target.Capabilities), policy.DecisionBundleCapability)
		for _, points := range []string{"0", "10000"} {
			changes[2].Value = bytes.Replace(explicitDecision, []byte(decision), []byte(program+`,"decisionRollout":{"id":"fixture-program","basisPoints":`+points+`}`), 1)
			for _, device := range []enrollment.ConfigurationTarget{target, compatible} {
				result, err := n.authority.Prepare(ctx, device, n.f.now)
				wanted := points == "10000" && slices.Contains(device.Capabilities, policy.DecisionBundleCapability)
				if err != nil || result == nil || (result.DecisionProgram != nil) != wanted ||
					(result.AlgorithmRevision == policy.ConfirmedFailoverAlgorithm) != wanted ||
					!bytes.Equal(result.EngineConfig, prepared.EngineConfig) {
					t.Fatal("decision program crossed device capability or cohort", err)
				}
				if wanted && *result.DecisionProgram != (policy.FailoverProgram{Revision: 7, Confirmations: 4, MinSwitchIntervalMs: 120000}) {
					t.Fatal("approved program changed")
				}
			}
		}
	})
	t.Run("explicit_pause_preserves_graph_and_stops_treatment_for_both_features", func(t *testing.T) {
		defer func() { changes[2].Value = explicitDecision }()
		const selector = `"decisionRevision":"m4-confirmed-v1"`
		for _, phase := range []struct {
			pause          string
			wantsTreatment bool
		}{{`,"paused":true`, false}, {`,"paused":false`, true}} {
			changes[2].Value = bytes.Replace(explicitDecision, []byte(selector),
				[]byte(selector+`,"decisionRollout":{"id":"fixture-pause","basisPoints":10000`+phase.pause+
					`},"probeCooldown":true,"probeCooldownRollout":{"id":"fixture-pause","basisPoints":10000`+phase.pause+`}`), 1)
			result, err := n.authority.Prepare(ctx, target, n.f.now)
			if err != nil || result == nil ||
				(result.AlgorithmRevision == policy.ConfirmedFailoverAlgorithm) != phase.wantsTreatment ||
				slices.Contains(result.RequiredCapabilities, policy.RouteDecision) != phase.wantsTreatment ||
				slices.Contains(result.RequiredCapabilities, policy.ReserveProbeCooldown) != phase.wantsTreatment ||
				!bytes.Equal(result.EngineConfig, prepared.EngineConfig) {
				t.Fatal("paused or resumed policy crossed treatment eligibility or changed the engine graph", err)
			}
		}
	})
	for _, point := range []string{"0", "10000"} {
		changes[2].Value = bytes.Replace(explicitDecision, []byte(`"decisionRevision":"m4-confirmed-v1"`),
			[]byte(`"decisionRevision":"m4-confirmed-v1","decisionRollout":{"id":"synthetic-algorithm","basisPoints":`+point+`}`), 1)
		for _, device := range []enrollment.ConfigurationTarget{target, old} {
			wanted := point == "10000" && slices.Contains(device.Capabilities, policy.RouteDecision)
			result, err := n.authority.Prepare(ctx, device, n.f.now)
			if err != nil || result == nil || (result.AlgorithmRevision == policy.ConfirmedFailoverAlgorithm) != wanted ||
				slices.Contains(result.RequiredCapabilities, policy.RouteDecision) != wanted ||
				!bytes.Equal(result.EngineConfig, prepared.EngineConfig) {
				t.Fatal("algorithm rollout changed the graph or selected an ineligible device", err)
			}
		}
	}
	// Use the actual authenticated device's bucket so this exercises both sides
	// of the cutoff without depending on a particular generated test identity.
	sum := sha256.Sum256([]byte("syn443/rollout-control/v1\x00fixture-combined\x00" + target.Device))
	bucket := int(binary.BigEndian.Uint64(sum[:8]) % 10000)
	for _, reserved := range []int{bucket + 1, bucket} {
		rollout := fmt.Sprintf(`{"id":"fixture-combined","basisPoints":10000,"controlBasisPoints":%d}`, reserved)
		fields := `"probeCooldown":true,"probeCooldownRollout":` + rollout +
			`,"decisionRevision":"m4-confirmed-v1","decisionRollout":` + rollout
		changes[2].Value = bytes.Replace(explicit, []byte(`"probeCooldown":true`), []byte(fields), 1)
		result, err := n.authority.Prepare(ctx, target, n.f.now)
		treatment := reserved == bucket
		if err != nil || result == nil || !bytes.Equal(result.EngineConfig, prepared.EngineConfig) ||
			(result.AlgorithmRevision == policy.ConfirmedFailoverAlgorithm) != treatment ||
			slices.Contains(result.RequiredCapabilities, policy.RouteDecision) != treatment ||
			slices.Contains(result.RequiredCapabilities, policy.ReserveProbeCooldown) != treatment {
			t.Fatal("shared control assignment was lost while preparing the authorized policy", err)
		}
	}
}

func TestSQLNetworkAuthorityRejectsForeignUnapprovedAndUnavailableInputs(t *testing.T) {
	n := newNetworkFixture(t)
	for _, change := range []string{"nil", "fence", "owner", "device", "key", "grant", "revision", "capability", "expired", "far-future", "mode", "plan", "profile", "locked", "outage", "cancelled", "role"} {
		t.Run(change, func(t *testing.T) {
			copy := *n.approved
			encoded, _ := json.Marshal(n.approved.Layers)
			if json.Unmarshal(encoded, &copy.Layers) != nil {
				t.Fatal("fixture copy")
			}
			copy.Target.Capabilities = append([]string(nil), copy.Target.Capabilities...)
			a := *n.authority
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			a.Layers = networkLayersFunc(func(context.Context, enrollment.ConfigurationTarget, time.Time) (*ApprovedNetworkLayers, error) {
				if change == "outage" {
					return nil, enrollment.ErrUnavailable
				}
				if change == "nil" {
					return nil, nil
				}
				return &copy, nil
			})
			switch change {
			case "fence":
				copy.Fence = nil
			case "owner":
				copy.Target.Owner = "other-owner"
			case "device":
				copy.Target.Device = "other-device"
			case "key":
				copy.Target.Thumbprint = "other-key"
			case "grant":
				copy.Target.GrantHash = "other-grant"
			case "revision":
				copy.Target.CurrentRevision++
			case "capability":
				copy.Target.Capabilities[0] = "future.v1"
			case "expired":
				copy.UntilMs = n.f.now.UnixMilli()
			case "far-future":
				copy.UntilMs = n.f.now.Add(8 * 24 * time.Hour).UnixMilli()
			case "mode":
				copy.Mode = "invented"
			case "plan":
				copy.Layers[0].Changes[0].Value = json.RawMessage(`2`)
			case "profile":
				copy.Layers[0].Changes[1].Value = json.RawMessage(`{"profiles":{"proxy":{"sourceId":"source-a","profileId":"unknown"}},"chains":{},"balancers":{},"final":"proxy"}`)
			case "locked":
				copy.Layers[0].Permissions = []configuration.Permission{{Path: "/graph/final", Mode: "locked"}}
				copy.Layers = append(copy.Layers, configuration.Layer{ID: "device-a", Kind: "device", Revision: 1, Changes: []configuration.Change{{Path: "/graph/final", Operation: "set", Value: json.RawMessage(`"direct"`)}}})
			case "cancelled":
				cancel()
			case "role":
				a.Sources = n.api
			}
			if value, err := a.Prepare(ctx, n.target, n.f.now); err == nil || value != nil {
				t.Fatal("unapproved input published", change)
			}
		})
	}
	for _, a := range []*NetworkAuthority{nil, {}, {Layers: n.authority.Layers}, {Sources: n.authority.Sources}} {
		if _, e := a.Prepare(context.Background(), n.target, n.f.now); e == nil {
			t.Fatal("missing authority accepted")
		}
	}
	if _, e := n.authority.Prepare(nil, n.target, n.f.now); e == nil {
		t.Fatal("nil context accepted")
	}
}

func TestSQLNetworkAuthorityFinalLayerSourceAndExpiryFencesRetainUnsignedDevice(t *testing.T) {
	for _, change := range []string{"layer", "disabled", "share", "expiry", "cancel"} {
		t.Run(change, func(t *testing.T) {
			n := newNetworkFixture(t)
			prepared, e := n.authority.Prepare(context.Background(), n.target, n.f.now)
			if e != nil {
				t.Fatal(e)
			}
			now := n.f.now
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch change {
			case "layer":
				prepared.Fence.(*networkFence).layers = networkFenceFunc(func(context.Context, *sql.Tx, time.Time) error { return enrollment.ErrDenied })
			case "disabled":
				if _, e = fixtureOwner.Exec(`UPDATE catalog_sources SET enabled=false WHERE id=$1`, n.source.ID); e != nil {
					t.Fatal(e)
				}
			case "share":
				if _, e = n.api.SetShares(context.Background(), n.actor, n.source.ID, n.source.Revision, catalog.Shares{Recipients: []catalog.Recipient{{Kind: "device", ID: "unrelated"}}}, "change-share-head", n.f.now); e != nil {
					t.Fatal(e)
				}
			case "expiry":
				now = now.Add(time.Hour)
			case "cancel":
				cancel()
			}
			tx, e := fixtureSigner.BeginTx(context.Background(), nil)
			if e != nil {
				t.Fatal(e)
			}
			defer tx.Rollback()
			if e = prepared.Fence.Lock(ctx, tx, now); e == nil {
				t.Fatal("late change ignored", change)
			}
			if change == "cancel" && !errors.Is(e, context.Canceled) {
				t.Fatal("cancellation changed class", e)
			}
			var revision int64
			if e = fixtureOwner.QueryRow(`SELECT revision FROM identity_devices WHERE id=$1`, n.target.Device).Scan(&revision); e != nil || revision != 0 {
				t.Fatal("fence altered publication", e)
			}
		})
	}
}

func TestSQLNetworkSubscriptionExpiryTracksOnlyCompiledProviderProfiles(t *testing.T) {
	n := newNetworkFixture(t)
	ctx, now := t.Context(), n.f.now
	external := importExternalRoute(t, n, "expiry-panel")
	prepare := func(want int64) *enrollment.PreparedConfiguration {
		t.Helper()
		value, err := n.authority.Prepare(ctx, n.target, now)
		if err != nil || value.SubscriptionExpiresMs != want {
			t.Fatal("unexpected subscription expiry on prepared configuration", err)
		}
		tx, err := fixtureSigner.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		locked, err := value.Fence.(*networkFence).LockWithSubscriptionExpiry(ctx, tx, now)
		if err != nil || locked != want {
			t.Fatalf("locked expiry got %d, want %d: %v", locked, want, err)
		}
		return value
	}
	original := n.approved.Layers[0].Changes[1].Value
	var graph configuration.Graph
	if err := json.Unmarshal(original, &graph); err != nil {
		t.Fatal(err)
	}
	graph.Profiles["proxy"], graph.Profiles["alias"] = external, external
	encoded, err := json.Marshal(graph)
	if err != nil {
		t.Fatal(err)
	}
	n.approved.Layers[0].Changes[1].Value = encoded
	before := prepare(0)
	view, err := n.api.GetSnapshot(ctx, n.actor, external.SourceID, "", now)
	if err != nil || len(view.Profiles) != 1 || view.Profiles[0].ID != external.ProfileID {
		t.Fatal("initial provider snapshot", err)
	}
	worker, err := catalog.NewStore(fixtureSourceWorker, bytes.Repeat([]byte{81}, 32))
	if err != nil {
		t.Fatal(err)
	}
	queued, err := n.api.Queue(ctx, n.actor, external.SourceID, view.Snapshot.SourceRevision, "refresh-expiry-panel", nil, now)
	if err != nil {
		t.Fatal(err)
	}
	job, err := worker.Claim(ctx, now)
	if err != nil || job.ID != queued.ID {
		t.Fatal("queued provider refresh", err)
	}
	deadline := now.Unix() + 300
	quota := subscriptions.Quota{Known: true, ExpiresAt: deadline, ObservedAt: now.Unix()}
	if current, err := worker.Complete(ctx, job, view.Profiles, quota, subscriptions.Cache{}, now); err != nil || current.State != "active" {
		t.Fatal("refreshed provider snapshot", err)
	}
	after := prepare(deadline * 1000)
	if after.UntilMs != deadline*1000 || !bytes.Equal(before.EngineConfig, after.EngineConfig) {
		t.Fatal("subscription metadata changed compiled route bytes or missed its deadline")
	}
	n.approved.UntilMs = deadline*1000 - 1
	prepare(0)
	n.approved.UntilMs = deadline * 1000
	prepare(deadline * 1000)
	n.approved.Layers[0].Changes[1].Value = original
	prepare(0)
}
