//go:build postgres

package deviceprovisioning

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/catalog"
	"github.com/nd4y/syn443-control-plane/internal/configuration"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
)

func TestSQLRolloutPreflightRequiresExactApprovedCohortsAndComparableRuntime(t *testing.T) {
	n, c, p := configurationControlFixture(t)
	n.f.v.p.ACR = "0"
	now := n.f.now
	approval := now.Add(-20 * time.Minute).UnixMilli()
	p.TargetKind, p.TargetID = "group", "synthetic-rollout-group"
	changes := slices.Clone(n.approved.Layers[0].Changes)
	var graph configuration.Graph
	if err := json.Unmarshal(changes[1].Value, &graph); err != nil {
		t.Fatal(err)
	}
	graph.Balancers["internal"] = configuration.Balancer{Type: "selector", Members: []string{"proxy", "alias"}, Default: "proxy"}
	changes[1].Value, _ = json.Marshal(graph)
	changes[2].Value = json.RawMessage(`{"schemaVersion":1,"requiredNetworks":["tcp"],"dnsFinal":"system","dnsStrategy":"prefer_ipv4",
 "rules":[{"id":"internal-rule","match":{"domains":["home.example.invalid"]},"networks":["tcp"],"action":"route","outbound":"internal"}],
 "routeFailover":{"selector":"internal","networkMode":"wifi","intent":"INTERNAL","decisionRevision":"m4-confirmed-v1","decisionRollout":{"id":"synthetic-wifi-wave","basisPoints":10000,"controlBasisPoints":5000}},
 "routeChecks":[{"outbound":"internal","required":true,"checks":[{"method":"tcp","target":"home.example.invalid:22"}]},
 {"outbound":"proxy","required":false,"checks":[{"method":"tcp","target":"home.example.invalid:22"}]},
 {"outbound":"alias","required":false,"checks":[{"method":"tcp","target":"home.example.invalid:22"}]}]}`)
	template := n.approved.Layers[0]
	template.Changes = changes
	layers := []configuration.Layer{template, {Kind: "group", ID: p.TargetID, Revision: 1}}
	if _, _, err := configuration.MergeNetworkPlan(context.Background(), layers); err != nil {
		t.Fatal("invalid synthetic rollout plan", err)
	}
	points := 10000
	rollout := &configuration.DeviceRollout{ID: "synthetic-wifi-wave", BasisPoints: &points, ControlBasisPoints: 5000}
	groups := make(map[configuration.Cohort][]string)
	p.Bundles = nil
	for i := range 64 {
		id := fmt.Sprintf("synthetic-pilot-%d", i)
		cohort, err := configuration.PreviewDeviceRollouts(id, rollout, nil)
		if err != nil {
			t.Fatal(err)
		}
		arm := cohort["decision"]
		if len(groups[arm]) < minimumRolloutSamples {
			groups[arm] = append(groups[arm], id)
			p.Bundles = append(p.Bundles, LayerBundle{Device: id, Layers: layers})
		}
	}
	control, treatment := groups[configuration.CohortControl], groups[configuration.CohortTreatment]
	if len(control) != 2 || len(treatment) != 2 {
		t.Fatal("synthetic cohorts did not meet the floor")
	}
	ownerExec := func(query string, args ...any) {
		t.Helper()
		if _, err := fixtureOwner.Exec(query, args...); err != nil {
			t.Fatal("fixture database", err)
		}
	}
	ownerExec(`DELETE FROM catalog_acl WHERE actor=$1`, n.actor.ID)
	grant := func(action, kind, target string, until int64) {
		ownerExec(`INSERT INTO catalog_acl(actor,action,target_kind,target_id,expires) VALUES($1,$2,$3,$4,$5)`, n.actor.ID, action, kind, target, until)
	}
	grant("configuration.drafts.read", "group", p.TargetID, now.Unix()+3600)
	grant("configuration.layers.read", "group", p.TargetID, now.Unix()+3600)
	grant("configuration.layers.read", "template", template.ID, now.Unix()+3600)
	proposal, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	const preview = "synthetic-approved-rollout"
	hash := configurationHash(proposal)
	ownerExec(`INSERT INTO managed_configuration_previews(id,actor,request_id,body_hash,body,ticket,issued_at_ms,expires_at_ms)
 VALUES($1,$2,$1,$3,$4,repeat('a',128),$5::bigint-1000,$5::bigint+1000)`, preview, n.actor.ID, hash, c.Store.Seal(proposal, layerProposalAAD(preview)), approval)
	// Seed the protected, publisher-owned projections for a disposable DB only.
	// The action must read them using the actual restricted control role.
	synthetic := n
	synthetic.target.Capabilities = append(slices.Clone(n.target.Capabilities), "route.failover.v1", policy.RouteDecision)
	for arm, ids := range groups {
		for _, id := range ids {
			seedConfigurationDevice(t, storedLayersFixture{n: synthetic}, id, true)
			grant("configuration.drafts.read", "device", id, now.Unix()+3600)
			ownerExec(`INSERT INTO managed_configuration_versions(device,revision,owner,jkt,grant_hash,actor,preview,body_hash,approved_at_ms,approval_receipt)
 SELECT d.id,1,d.owner,d.jkt,a.grant_hash,$2,$3,$4,$5,decode(repeat('00',29),'hex') FROM identity_devices d JOIN identity_accounts a ON a.owner=d.owner WHERE d.id=$1`, id, n.actor.ID, preview, hash, approval)
			ownerExec(`INSERT INTO managed_configuration_heads(device,revision,body_hash) VALUES($1,1,$2)`, id, hash)
			algorithm := policy.BaselineAlgorithm
			if arm == configuration.CohortTreatment {
				algorithm = policy.ConfirmedFailoverAlgorithm
			}
			publication := []byte("synthetic approved envelope")
			ownerExec(`UPDATE identity_devices d SET revision=1,publication=$2,offline_until=$3,publication_grant_hash=a.grant_hash,
 publication_source_policy_revision=1,publication_source_revision=1,publication_source_hash=$4,
 publication_view=jsonb_build_object('envelopeHash',encode(sha256($2::bytea),'hex'),'settings',
 jsonb_build_object('revision',1,'algorithmRevision',$5::text,'offlineUntilMs',$3::bigint*1000))
 FROM identity_accounts a WHERE d.id=$1 AND a.owner=d.owner`, id, publication, now.Unix()+3600, hash, algorithm)
			activationAt := now.Add(-90 * time.Second)
			if id == control[0] {
				activationAt = now.Add(-16 * time.Minute)
			}
			ownerExec(`INSERT INTO identity_policy_activation VALUES($1,1,$2,1,'committed',1,$3)`, id, identity.Hash(publication), activationAt.UnixMilli())
			ownerExec(`INSERT INTO identity_runtime_observations(device,key_thumbprint,sequence,report_hash,build,phase,policy_revision,engine_known,engine_active,network,sampled_at_ms,received_at_ms)
 SELECT id,jkt,1,$2,203,'online',1,true,true,'wifi',$3,$3 FROM identity_devices WHERE id=$1`, id, identity.Hash([]byte("synthetic runtime")), now.Add(-time.Minute).UnixMilli())
		}
	}
	api, err := catalog.NewAPI(n.api, n.f.v, c.Origin, c.AssuranceACR, false)
	if err != nil {
		t.Fatal(err)
	}
	api.Configurations = c.ControlAction
	api.Clock = func() time.Time { return now }
	call := func(input any, label string, status int) rolloutPreflightReport {
		t.Helper()
		raw, token, proof := configurationCall(t, n, c, rolloutPreflightAction, identity.Hash([]byte(label)), input)
		req := httptest.NewRequest(http.MethodPost, c.Origin+"/v1/control/action", bytes.NewReader(raw))
		req.RemoteAddr = "127.0.0.1:8000"
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "DPoP "+token)
		req.Header.Set("DPoP", proof)
		response := httptest.NewRecorder()
		api.ServeHTTP(response, req)
		var result rolloutPreflightReport
		if response.Code != status || status == 200 && json.Unmarshal(response.Body.Bytes(), &result) != nil {
			t.Fatalf("%s returned HTTP %d, expected %d", label, response.Code, status)
		}
		return result
	}
	input := rolloutPreflightInput{Device: treatment[0], Revision: 1, Hash: hash, Build: 203}
	result := call(input, "covered synthetic rollout", 200)
	want := rolloutCoverage{Eligible: 2, Issued: 2, Committed: 2, Comparable: 2}
	if result.State != "snapshot_ready" || result.Control != want || result.Treatment != want {
		t.Fatal("ready snapshot did not count both arms")
	}
	legacy, _ := json.Marshal(result)
	if bytes.Contains(legacy, []byte(`"health"`)) {
		t.Fatal("legacy report changed shape")
	}
	detail := input
	detail.Detail = "unsupported"
	call(detail, "unsupported observation detail", 400)
	detail.Detail = "health"
	// Change only the observations. The earlier group approval remains unchanged.
	for id, phase := range map[string]string{treatment[0]: "recovering", control[1]: "starting"} {
		ownerExec(`UPDATE identity_runtime_observations SET sequence=2,phase=$2,received_at_ms=$3,sampled_at_ms=$3 WHERE device=$1`,
			id, phase, now.Add(-15*time.Second).UnixMilli())
	}
	result = call(detail, "coverage includes unhealthy and recent recipients", 200)
	if result.State != "snapshot_ready" || result.Control.Health == nil || result.Treatment.Health == nil ||
		*result.Control.Health != (rolloutHealth{Online: 1, Other: 1, RecentActivation: 1}) ||
		*result.Treatment.Health != (rolloutHealth{Online: 1, Recovering: 1, RecentActivation: 2}) {
		t.Fatal("approval age or a live engine hid unsettled observations")
	}
	serialized, _ := json.Marshal(result)
	for _, id := range append(slices.Clone(control), treatment...) {
		if bytes.Contains(serialized, []byte(id)) || bytes.Contains(serialized, []byte(p.TargetID)) || bytes.Contains(serialized, []byte(hash)) {
			t.Fatal("aggregate exposed internal identity")
		}
	}
	ownerExec(`DELETE FROM identity_runtime_observations WHERE device=$1`, treatment[1])
	ownerExec(`INSERT INTO identity_runtime_observations(device,key_thumbprint,sequence,report_hash,build,phase,policy_revision,engine_known,engine_active,network,sampled_at_ms,received_at_ms)
 SELECT id,jkt,1,$2,203,'online',1,true,true,'wifi',$3,$4 FROM identity_devices WHERE id=$1`, treatment[1], identity.Hash([]byte("skewed sample")),
		now.Add(-75*time.Second).UnixMilli(), now.Add(-91*time.Second).UnixMilli())
	result = call(detail, "clock skew cannot move preactivation report forward", 200)
	if result.State != "insufficient_coverage" || result.Treatment.UnknownRuntime != 1 || result.Treatment.Health == nil ||
		*result.Treatment.Health != (rolloutHealth{Recovering: 1, RecentActivation: 1}) {
		t.Fatal("report received before activation contributed to health")
	}
	// Each offset describes a separate first observation. Consecutive
	// observations of one device must be at least 30 seconds apart.
	for _, offset := range []int64{0, 15, 999, 1000} {
		sec := now.Add(-90*time.Second).Unix() * 1000
		ownerExec(`DELETE FROM identity_runtime_observations WHERE device=$1`, treatment[1])
		ownerExec(`INSERT INTO identity_runtime_observations(device,key_thumbprint,sequence,report_hash,build,phase,policy_revision,engine_known,engine_active,network,sampled_at_ms,received_at_ms)
 SELECT id,jkt,1,$2,203,'online',1,true,true,'wifi',$3,$4 FROM identity_devices WHERE id=$1`, treatment[1], identity.Hash([]byte("boundary sample")),
			now.Add(-75*time.Second).UnixMilli(), sec+offset)
		result = call(detail, fmt.Sprintf("server receipt offset %d", offset), 200)
		if offset < 1000 {
			if result.Treatment.UnknownRuntime != 1 || result.Treatment.Comparable != 1 {
				t.Fatal("same-second receipt was treated as proof of activation order")
			}
		} else if result.Treatment.UnknownRuntime != 0 || result.Treatment.Comparable != 2 {
			t.Fatal("receipt after the activation second was lost")
		}
	}
	ownerExec(`DELETE FROM identity_runtime_observations WHERE device=$1`, treatment[1])
	ownerExec(`DELETE FROM identity_runtime_observations WHERE device=$1`, control[1])
	ownerExec(`INSERT INTO identity_runtime_observations(device,key_thumbprint,sequence,report_hash,build,phase,policy_revision,engine_known,engine_active,network,sampled_at_ms,received_at_ms)
 SELECT id,jkt,1,$2,202,'online',1,true,true,'wifi',$3,$3 FROM identity_devices WHERE id=$1`, control[1], identity.Hash([]byte("other synthetic build")), now.Add(-time.Minute).UnixMilli())
	result = call(input, "synthetic observation unavailable", 200)
	if result.State != "insufficient_coverage" || result.Treatment.UnknownRuntime != 1 || result.Control.DifferentBuild != 1 || result.Treatment.Eligible != 2 {
		t.Fatal("silence or another APK counted as comparable")
	}
	ownerExec(`DELETE FROM identity_policy_activation WHERE device=$1`, treatment[1])
	ownerExec(`INSERT INTO identity_policy_activation VALUES($1,1,$2,1,'rolled_back',0,$3)`, treatment[1], identity.Hash([]byte("rolled back synthetic envelope")), now.Add(-time.Minute).UnixMilli())
	result = call(input, "synthetic rollback", 200)
	if result.State != "activation_failure" || result.Treatment.RolledBack != 1 {
		t.Fatal("signed publication rollback was missed")
	}
	wrong := input
	wrong.Hash = strings.Repeat("0", 64)
	call(wrong, "unapproved synthetic hash", 403)
	call(map[string]any{"device": input.Device, "revision": input.Revision, "hash": input.Hash, "build": input.Build, "otherDevice": "foreign"}, "open payload", 400)
	ownerExec(`DELETE FROM catalog_acl WHERE actor=$1 AND target_kind='device' AND target_id=$2`, n.actor.ID, control[1])
	call(input, "missing peer authority", 403)
}
