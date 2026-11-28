//go:build postgres

package enrollment

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/configuration"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/nd4y/syn443-control-plane/internal/subscriptions"
)

func TestSQLMeasurementScopePolicyOptInAndBinding(t *testing.T) {
	f := newFixture(t, 2)
	deviceKey, foreignKey := key(t), key(t)
	prepared := measurementScopePreparation(t)
	capabilities := append(slices.Clone(f.grant.Template.RequiredCapabilities), prepared.RequiredCapabilities...)
	capabilities = append(capabilities, policy.DecisionBundleCapability)
	session, _, _ := f.registerWithCapabilities(t, deviceKey, capabilities)
	foreign, _, _ := f.registerWithCapabilities(t, foreignKey, capabilities)

	publisher := f.publisher()
	publisher.Configurations = fixtureConfigurationAuthority(func(_ context.Context, target ConfigurationTarget, _ time.Time) (*PreparedConfiguration, error) {
		current := *prepared
		current.Fence = &fixtureConfigurationFence{}
		if target.Device == foreign.DeviceID {
			current.Source = ConfigurationSource{}
		}
		return &current, nil
	})
	publish := func(device string) {
		t.Helper()
		if err := publisher.publish(t.Context(), device, f.now); err != nil {
			t.Fatal(err)
		}
	}
	publish(session.DeviceID)
	publish(foreign.DeviceID)

	const path = "/v1/device/policy"
	fetch := func(t *testing.T, signer *ecdsa.PrivateKey, s Session, optIn ...string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, f.origin+path, nil)
		r.RemoteAddr = "127.0.0.1:12345"
		r.Header.Set("Authorization", "DPoP "+s.AccessToken)
		r.Header.Set("DPoP", signed(t, signer, http.MethodGet, f.origin+path, s.AccessToken, s.Nonce, nil, f.now))
		for _, value := range optIn {
			r.Header.Add(acceptMeasurementScope, value)
		}
		response := httptest.NewRecorder()
		f.api.ServeHTTP(response, r)
		return response
	}
	verify := func(r *httptest.ResponseRecorder, signer *ecdsa.PrivateKey, s Session) policy.Payload {
		t.Helper()
		expect(t, r, http.StatusOK)
		thumb, err := identity.PublicJWK(&signer.PublicKey).Thumbprint()
		if err != nil {
			t.Fatal(err)
		}
		payload, err := policy.VerifyBound(r.Body.String(), f.api.Roots, s.DeviceID, thumb, f.now)
		if err != nil || payload.DecisionBundle == "" {
			t.Fatal("verified policy with the approved program is required", err)
		}
		return payload
	}

	legacy := fetch(t, deviceKey, session)
	assigned := verify(legacy, deviceKey, session)
	exactEnvelope := legacy.Body.String()
	if legacy.Header().Get("Content-Type") != "application/jose" || legacy.Header().Get("ETag") != `"`+identity.Hash(legacy.Body.Bytes())+`"` {
		t.Fatal("legacy policy content type or ETag changed")
	}
	for _, tc := range []struct {
		name string
		opt  []string
	}{
		{"absent", nil}, {"empty", []string{""}}, {"unknown", []string{"2"}},
		{"duplicate", []string{"1", "1"}}, {"combined", []string{"1, 1"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := fetch(t, deviceKey, session, tc.opt...)
			expect(t, r, http.StatusOK)
			if r.Body.String() != exactEnvelope || r.Header().Get("ETag") != legacy.Header().Get("ETag") ||
				len(r.Header().Values(measurementScopeHeader)) != 0 {
				t.Fatal("ordinary request must receive the exact unchanged policy without the witness")
			}
		})
	}

	optedIn := fetch(t, deviceKey, session, "1")
	expect(t, optedIn, http.StatusOK)
	if optedIn.Body.String() != exactEnvelope || optedIn.Header().Get("ETag") != legacy.Header().Get("ETag") {
		t.Fatal("opt-in replaced the original policy or its ETag")
	}
	headers := optedIn.Header().Values(measurementScopeHeader)
	if len(headers) != 1 {
		t.Fatal("opt-in must return exactly one signed witness")
	}
	witness := headers[0]
	scope, err := policy.VerifyMeasurementScope(witness, exactEnvelope, assigned, f.api.Roots, f.now)
	if err != nil || len(scope) != 64 || scope == prepared.MeasurementContext {
		t.Fatal("measurement witness did not attest the exact policy or exposed internal lineage", err)
	}
	var sealed []byte
	if err := fixtureOwner.QueryRow(`SELECT publication_measurement_scope FROM identity_devices WHERE id=$1`, session.DeviceID).Scan(&sealed); err != nil ||
		len(sealed) == 0 || bytes.Contains(sealed, []byte(witness)) {
		t.Fatal("publisher did not persist an encrypted witness", err)
	}

	other := fetch(t, foreignKey, foreign, "1")
	foreignPolicy := verify(other, foreignKey, foreign)
	if other.Body.String() != fetch(t, foreignKey, foreign).Body.String() || len(other.Header().Values(measurementScopeHeader)) != 0 {
		t.Fatal("an unlinked source must receive the ordinary policy without a witness")
	}
	if _, err := policy.VerifyMeasurementScope(witness, other.Body.String(), foreignPolicy, f.api.Roots, f.now); err == nil {
		t.Fatal("an existing witness verified for another device's policy")
	}
	wrongKey := fetch(t, foreignKey, session, "1")
	expect(t, wrongKey, http.StatusForbidden)
	if len(wrongKey.Header().Values(measurementScopeHeader)) != 0 {
		t.Fatal("another device's key received a witness for this access token")
	}

	// The previous publisher's SQL never assigned the newer witness column.
	// Reproduce a legitimate next policy using the exact old update shape,
	// retaining the old encrypted witness with the invariant trigger enabled.
	next := assigned
	next.Revision++
	next.DecisionBundle, err = policy.IssueFailoverProgram(next, *prepared.DecisionProgram, publisher.KeyID, publisher.Key)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(next)
	if err != nil {
		t.Fatal(err)
	}
	nextEnvelope, err := policy.Sign(body, publisher.KeyID, publisher.Key, session.DeviceID, next.Revision, f.now)
	if err != nil {
		t.Fatal(err)
	}
	encrypted := f.worker.Seal([]byte(nextEnvelope), "publication/v1/"+session.DeviceID+"/"+formatInt(next.Revision))
	settings := next.ConsoleSettings()
	if settings != nil {
		settings.DecisionProgramRevision = prepared.DecisionProgram.Revision
	}
	view, err := json.Marshal(settings)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fixturePublisher.Exec(`UPDATE identity_devices SET approved=true,publication=$2,revision=$3,refresh_after=$4,offline_until=$5,publication_error='',retry_after=0,publication_grant_hash=$6,publication_source_policy_revision=$3,publication_source_revision=$7,publication_source_hash=$8,publication_view=CASE WHEN $9::jsonb<>'null'::jsonb THEN jsonb_build_object('settings',$9::jsonb,'envelopeHash',encode(sha256($2::bytea),'hex')) END WHERE id=$1`,
		session.DeviceID, encrypted, next.Revision, next.RefreshAfterMs/1000, next.OfflineUntilMs/1000, f.grant.Hash(), prepared.Source.Revision, prepared.Source.Hash, view); err != nil {
		t.Fatal("previous writer could not advance the policy", err)
	}
	var retained []byte
	if err := fixtureOwner.QueryRow(`SELECT publication_measurement_scope FROM identity_devices WHERE id=$1`, session.DeviceID).Scan(&retained); err != nil || !bytes.Equal(sealed, retained) {
		t.Fatal("fixture did not keep the obsolete encrypted witness", err)
	}
	stale := fetch(t, deviceKey, session, "1")
	current := verify(stale, deviceKey, session)
	if stale.Body.String() != nextEnvelope || current.Revision != next.Revision || len(stale.Header().Values(measurementScopeHeader)) != 0 {
		t.Fatal("obsolete witness leaked or interfered with ordinary VPN policy delivery")
	}
	if _, err := policy.VerifyMeasurementScope(witness, nextEnvelope, current, f.api.Roots, f.now); err == nil {
		t.Fatal("an obsolete witness verified for a new policy revision")
	}

	publish(session.DeviceID)
	renewed := fetch(t, deviceKey, session, "1")
	renewedPolicy := verify(renewed, deviceKey, session)
	renewedScope, err := policy.VerifyMeasurementScope(renewed.Header().Get(measurementScopeHeader), renewed.Body.String(), renewedPolicy, f.api.Roots, f.now)
	if err != nil || renewedScope != scope || renewedPolicy.Revision != next.Revision+1 {
		t.Fatal("normal same-lineage renewal must restore the label on the new exact policy", err)
	}
	revoke, err := json.Marshal(map[string]string{"requestId": random()})
	if err != nil {
		t.Fatal(err)
	}
	expect(t, f.call(t, deviceKey, http.MethodPost, "/v1/device/revoke", session.AccessToken, session.Nonce, revoke), http.StatusNoContent)
	revoked := fetch(t, deviceKey, session, "1")
	expect(t, revoked, http.StatusForbidden)
	if len(revoked.Header().Values(measurementScopeHeader)) != 0 {
		t.Fatal("revoked binding received the persisted witness")
	}
	writeMeasurementScopeInterop(t, publisher.KeyID, &f.key.PublicKey, f.now, assigned, scope, exactEnvelope, witness)
}

func writeMeasurementScopeInterop(t *testing.T, keyID string, root *ecdsa.PublicKey, now time.Time, assigned policy.Payload, scope, envelope, witness string) {
	t.Helper()
	stage := os.Getenv("SYN443_MEASUREMENT_INTEROP_OUTPUT")
	if stage == "" {
		return
	}
	spki, err := x509.MarshalPKIXPublicKey(root)
	if err != nil {
		t.Fatal(err)
	}
	type compactDocument struct {
		HeaderHex    string `json:"headerHex"`
		PayloadHex   string `json:"payloadHex"`
		SignatureHex string `json:"signatureHex"`
	}
	components := func(compact string) compactDocument {
		parts := strings.Split(compact, ".")
		if len(parts) != 3 {
			t.Fatal("expected an issued compact document")
		}
		for i, part := range parts {
			raw, err := b64.Strict().DecodeString(part)
			if err != nil || b64.EncodeToString(raw) != part {
				t.Fatal("invalid compact document component", err)
			}
			parts[i] = hex.EncodeToString(raw)
		}
		return compactDocument{HeaderHex: parts[0], PayloadHex: parts[1], SignatureHex: parts[2]}
	}
	vector := struct {
		SchemaVersion int             `json:"schemaVersion"`
		KeyID         string          `json:"keyId"`
		SPKIHex       string          `json:"spkiHex"`
		NowMs         int64           `json:"nowMs"`
		Device        string          `json:"device"`
		KeyThumbprint string          `json:"keyThumbprint"`
		Scope         string          `json:"scope"`
		Policy        compactDocument `json:"policy"`
		Witness       compactDocument `json:"witness"`
	}{
		SchemaVersion: 1, KeyID: keyID, SPKIHex: hex.EncodeToString(spki), NowMs: now.UnixMilli(),
		Device: assigned.TargetDevice, KeyThumbprint: assigned.KeyThumbprint, Scope: scope,
		Policy: components(envelope), Witness: components(witness),
	}
	raw, err := json.MarshalIndent(vector, "", "  ")
	if err != nil || len(raw)+1 > 64*1024 {
		t.Fatal("invalid or oversized public interop vector", err)
	}
	file, err := os.OpenFile(stage, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal(err)
	}
	_, writeErr := file.Write(append(raw, '\n'))
	closeErr := file.Close()
	if writeErr != nil || closeErr != nil {
		t.Fatal("could not save the public interop vector", writeErr, closeErr)
	}
}

func measurementScopePreparation(t *testing.T) *PreparedConfiguration {
	t.Helper()
	graph, err := configuration.CompileGraph(configuration.Graph{
		Profiles: map[string]configuration.ProfileReference{
			"entry":   {SourceID: "source", ProfileID: "entry"},
			"reserve": {SourceID: "source", ProfileID: "reserve"},
		},
		Balancers: map[string]configuration.Balancer{
			"internal": {Type: "selector", Members: []string{"entry", "reserve"}, Default: "entry"},
		},
		Final: "entry",
	}, func(ref configuration.ProfileReference) (subscriptions.Profile, error) {
		outbound, err := json.Marshal(map[string]any{"type": "http", "tag": ref.ProfileID, "server": ref.ProfileID + ".example.invalid", "server_port": 443})
		return subscriptions.Profile{ID: ref.ProfileID, Kind: "http", Outbound: outbound}, err
	})
	if err != nil {
		t.Fatal(err)
	}
	program := policy.FailoverProgram{Revision: 7, Confirmations: 4, MinSwitchIntervalMs: 120000}
	settings := configuration.NetworkSettings{
		SchemaVersion: 1, RequiredNetworks: []string{"tcp"}, DNSFinal: "system", DNSStrategy: "prefer_ipv4",
		Rules: []configuration.RouteRule{{
			ID: "home", HostMatch: configuration.HostMatch{Domains: []string{"node.home.example.invalid"}},
			Networks: []string{"tcp"}, Action: "route", Outbound: "internal",
		}},
		RouteFailover: &configuration.RouteFailoverPlan{
			Selector: "internal", NetworkMode: "wifi", Intent: "INTERNAL",
			DecisionRevision: policy.ConfirmedFailoverAlgorithm, DecisionProgram: &program,
		},
	}
	for _, tag := range []string{"internal", "entry", "reserve"} {
		settings.RouteChecks = append(settings.RouteChecks, configuration.OutboundCheckPlan{
			Outbound: tag, Required: tag == "internal",
			Checks: []configuration.OutboundCheck{{Method: "tcp", Target: "node.home.example.invalid:22"}},
		})
	}
	engine, err := configuration.CompileNetwork(graph, settings)
	if err != nil {
		t.Fatal(err)
	}
	prepared, _, _ := configuredPreparation(t)
	prepared.EngineConfig = engine
	prepared.AlgorithmRevision = policy.ConfirmedFailoverAlgorithm
	prepared.DecisionProgram = &program
	prepared.RequiredCapabilities = []string{"route.health.v1", "route.failover.v1", policy.RouteDecision}
	prepared.MeasurementContext = strings.Repeat("a1", 32)
	prepared.Source = ConfigurationSource{Revision: 3, Hash: strings.Repeat("bc", 32)}
	return prepared
}
