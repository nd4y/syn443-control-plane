//go:build postgres

package deviceprovisioning

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/configuration"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/policy"
)

func TestSQLNetworkAuthorityIssuesOnlyNegotiatedHTTPSStatus(t *testing.T) {
	n := newNetworkFixture(t)
	n.approved.Layers[0].Changes[2].Value = json.RawMessage(`{"schemaVersion":1,"requiredNetworks":["tcp"],"dnsFinal":"system","dnsStrategy":"prefer_ipv4","routeChecks":[{"outbound":"proxy","required":true,"checks":[{"method":"https_status","target":"https://service.example.invalid/ready","http_method":"HEAD","expected_status":202},{"method":"https_204","target":"https://service.example.invalid/empty"}]}]}`)
	n.authority.Layers = networkLayersFunc(func(_ context.Context, target enrollment.ConfigurationTarget, _ time.Time) (*ApprovedNetworkLayers, error) {
		approved := *n.approved
		approved.Target = target
		return &approved, nil
	})
	target := n.target
	target.Capabilities = append(slices.Clone(target.Capabilities), "route.health.v1")
	ctx := context.Background()
	if _, err := n.authority.Prepare(ctx, target, n.f.now); !errors.Is(err, enrollment.ErrDenied) {
		t.Fatal("substituted legacy capability", err)
	}
	target.Capabilities = append(target.Capabilities, policy.RouteHTTPSStatus)
	prepared, err := n.authority.Prepare(ctx, target, n.f.now)
	if err != nil || !slices.Contains(prepared.RequiredCapabilities, policy.RouteHTTPSStatus) {
		t.Fatal("missing negotiated predicate", err)
	}
	var engine struct {
		Checks []configuration.OutboundCheckPlan `json:"route_checks"`
	}
	if json.Unmarshal(prepared.EngineConfig, &engine) != nil || len(engine.Checks) != 1 || !engine.Checks[0].Required ||
		len(engine.Checks[0].Checks) != 2 || engine.Checks[0].Checks[1].Method != "https_204" {
		t.Fatal("invalid issued probe")
	}
	check := engine.Checks[0].Checks[0]
	if check.Method != "https_status" || check.HTTPMethod != "HEAD" || check.ExpectedStatus != 202 {
		t.Fatal("issued predicate differs")
	}
	tx, err := fixtureSigner.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err = prepared.Fence.Lock(ctx, tx, n.f.now); err != nil {
		t.Fatal("SQL authority fence failed", err)
	}
}

func TestSQLRequiredStatusOnlyCannotReplacePublishedPolicy(t *testing.T) {
	n := newCheckPlanNetworkFixture(t, policy.RouteHTTPSStatus)
	ctx := t.Context()
	revision, previous := retainedCheckPlanPublication(t, n)
	layer := &n.approved.Layers[0].Changes[2]
	layer.Value = json.RawMessage(`{"schemaVersion":1,"requiredNetworks":["tcp"],"dnsFinal":"system","dnsStrategy":"prefer_ipv4",
		"routeChecks":[{"outbound":"proxy","required":true,"profile":{"schemaVersion":2,"id":"health","revision":1,"deadlineMs":12000,
		"leaves":[{"id":"status","check":{"method":"https_status","target":"https://service.example.invalid/ready","http_method":"GET","expected_status":200}},
		{"id":"empty","check":{"method":"https_204","target":"https://service.example.invalid/empty"}}],
		"gates":[],"stages":[{"any":[{"leaf":"status"},{"leaf":"empty"}]}]}}]}`)
	if got, err := n.authority.Prepare(ctx, n.target, n.f.now); got != nil || !errors.Is(err, configuration.ErrInvalid) {
		t.Fatal("status-only alternative reached publication preparation", err)
	}
	if err := n.publisher.RunOnce(ctx, n.f.now); err != nil {
		t.Fatal(err)
	}
	var retry int64
	err := fixtureOwner.QueryRowContext(ctx, `SELECT retry_after FROM identity_devices WHERE id=$1 AND approved AND publication_error<>''`, n.target.Device).Scan(&retry)
	if next, current := retainedCheckPlanPublication(t, n); err != nil || retry != n.f.now.Unix()+30 || next != revision || !bytes.Equal(current, previous) {
		t.Fatal("refused profile replaced the signed policy or lost its retry", err)
	}

	// Make both checks mandatory on this path and use the scheduled retry.
	layer.Value = bytes.Replace(layer.Value, []byte(`"any"`), []byte(`"all"`), 1)
	now := time.Unix(retry, 0)
	prepared, err := n.authority.Prepare(ctx, n.target, now)
	if err != nil || prepared == nil {
		t.Fatal("mandatory application evidence rejected", err)
	}
	if err = n.publisher.RunOnce(ctx, now); err != nil {
		t.Fatal(err)
	}
	next, sealed := retainedCheckPlanPublication(t, n)
	if next != revision+1 {
		t.Fatal("corrected profile was not published on retry")
	}
	raw, err := n.publisher.Store.Open(sealed, "publication/v1/"+n.target.Device+"/"+fmt.Sprint(next))
	if err != nil {
		t.Fatal(err)
	}
	verified, err := policy.VerifyBound(string(raw), map[string]*ecdsa.PublicKey{"fixture-root": &n.f.key.PublicKey}, n.target.Device, n.target.Thumbprint, now)
	if err != nil || verified.EngineConfigB64 != base64.RawURLEncoding.EncodeToString(prepared.EngineConfig) ||
		!slices.Contains(verified.RequiredCapabilities, policy.RouteHTTPSStatus) || !slices.Contains(verified.RequiredCapabilities, policy.RouteCheckPlanV2) {
		t.Fatal("published policy does not bind the corrected status profile", err)
	}
}
