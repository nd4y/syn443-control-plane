//go:build postgres

package deviceprovisioning

import (
	"bytes"
	"crypto/ecdsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/nd4y/syn443-control-plane/internal/configuration"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/policy"
)

func TestSQLNetworkAuthorityPublishesOnlyNegotiatedHTTPSBody(t *testing.T) {
	n := newCheckPlanNetworkFixture(t, policy.RouteHTTPSBody)
	ctx := t.Context()
	check := configuration.OutboundCheck{Method: "https_body", Target: "https://service.example.invalid/ready", ExpectedBodySHA256: strings.Repeat("a", 64)}
	var network configuration.NetworkSettings
	if err := json.Unmarshal(n.approved.Layers[0].Changes[2].Value, &network); err != nil {
		t.Fatal(err)
	}
	profile := network.RouteChecks[0].Profile
	index := slices.IndexFunc(profile.Leaves, func(leaf configuration.OutboundCheckLeaf) bool { return leaf.ID == "tcp" })
	if index < 0 {
		t.Fatal("missing fixture probe")
	}
	profile.Leaves[index].Check = check
	raw, err := json.Marshal(network)
	if err != nil {
		t.Fatal(err)
	}
	n.approved.Layers[0].Changes[2].Value = raw
	rev, before := retainedCheckPlanPublication(t, n)
	old := n.target
	old.Capabilities = slices.DeleteFunc(slices.Clone(old.Capabilities), func(c string) bool { return c == policy.RouteHTTPSBody })
	old.Capabilities = append(old.Capabilities, policy.RouteHTTPSStatus)
	if got, err := n.authority.Prepare(ctx, old, n.f.now); got != nil || !errors.Is(err, enrollment.ErrDenied) {
		t.Fatal("status-only client received a body profile", err)
	}
	if next, after := retainedCheckPlanPublication(t, n); next != rev || !bytes.Equal(before, after) {
		t.Fatal("denial changed the previous publication")
	}
	prepared, err := n.authority.Prepare(ctx, n.target, n.f.now)
	if err != nil || !slices.Contains(prepared.RequiredCapabilities, policy.RouteHTTPSBody) || slices.Contains(prepared.RequiredCapabilities, policy.RouteHTTPSStatus) {
		t.Fatal("incorrect body negotiation", err)
	}
	if err = n.publisher.RunOnce(ctx, n.f.now); err != nil {
		t.Fatal(err)
	}
	revision, sealed := retainedCheckPlanPublication(t, n)
	if revision != rev+1 {
		t.Fatal("new policy was not published")
	}
	plain, err := n.publisher.Store.Open(sealed, "publication/v1/"+n.target.Device+"/"+fmt.Sprint(revision))
	if err != nil {
		t.Fatal(err)
	}
	verified, err := policy.VerifyBound(string(plain), map[string]*ecdsa.PublicKey{"fixture-root": &n.f.key.PublicKey}, n.target.Device, n.target.Thumbprint, n.f.now)
	if err != nil || !slices.Contains(verified.RequiredCapabilities, policy.RouteHTTPSBody) || slices.Contains(verified.RequiredCapabilities, policy.RouteHTTPSStatus) {
		t.Fatal("signed capability mismatch", err)
	}
	engine, err := base64.RawURLEncoding.Strict().DecodeString(verified.EngineConfigB64)
	var issued struct {
		Checks []configuration.OutboundCheckPlan `json:"route_checks"`
	}
	if err != nil || !bytes.Equal(engine, prepared.EngineConfig) || json.Unmarshal(engine, &issued) != nil || len(issued.Checks) != 1 ||
		issued.Checks[0].Profile == nil || !slices.Contains(issued.Checks[0].AllChecks(), check) {
		t.Fatal("signed profile lost the exact body predicate")
	}
}
