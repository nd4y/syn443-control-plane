package supportdiagnostic

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/contracts"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/nd4y/syn443-control-plane/internal/supportdiagnostic/contract"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
)

func diagnosticAuthorityFixture(f routeAssignmentFixture) (contract.Command, supportstatus.ReconnectBinding, contract.OperatorBinding) {
	c := contract.Command{SchemaVersion: 1, Action: Action, CommandID: identity.Hash([]byte("synthetic diagnostic command")),
		TargetDevice: f.active.DeviceID, KeyThumbprint: f.active.KeyThumbprint, AuthorizationBinding: identity.Hash([]byte("synthetic authority")),
		SecurityEpoch: f.payload.SecurityEpoch, RevocationFloor: f.payload.RevocationFloor, RequestedAtMs: f.now.UnixMilli(),
		ExpiresAtMs: f.now.Add(time.Duration(f.request.TTLSeconds) * time.Second).UnixMilli(), RouteRef: f.request.RouteRef}
	live := supportstatus.ReconnectBinding{TargetDevice: c.TargetDevice, KeyThumbprint: c.KeyThumbprint,
		AuthorizationBinding: c.AuthorizationBinding, SecurityEpoch: c.SecurityEpoch, RevocationFloor: c.RevocationFloor,
		UntilMs: f.now.Add(100 * time.Second).UnixMilli()}
	operator := contract.OperatorBinding{RequesterHash: identity.Hash([]byte("synthetic request owner")),
		GrantIncarnation: 9, UntilMs: f.now.Add(110 * time.Second).UnixMilli()}
	return c, live, operator
}

func TestAssignedRouteDiagnosticCommandBindsCanonicalReference(t *testing.T) {
	f := newRouteAssignmentFixture(t)
	c, _, _ := diagnosticAuthorityFixture(f)
	if err := contract.ValidateCommandForRequest(c, f.request); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := contract.DecodeCommand(raw)
	if decoded != c || err != nil {
		t.Fatal("canonical command could not be recovered", err)
	}
	canonical, err := policy.Canonical(raw)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := contract.CommandHash(c)
	if err != nil || digest != identity.Hash(canonical) {
		t.Fatal("command and policy canonical encoders disagreed", err)
	}
	for name, edit := range map[string]func(*contract.Command){
		"publication": func(c *contract.Command) { c.RouteRef.PolicyRevision++ },
		"content":     func(c *contract.Command) { c.RouteRef.ContentHash = strings.Repeat("0", 64) },
		"outbound":    func(c *contract.Command) { c.RouteRef.OutboundTag = "synthetic-other" },
		"profile":     func(c *contract.Command) { c.RouteRef.ProfileID = "synthetic-other" },
		"version":     func(c *contract.Command) { c.RouteRef.ProfileRevision++ },
		"deadline":    func(c *contract.Command) { c.ExpiresAtMs += 1000 },
	} {
		t.Run(name, func(t *testing.T) {
			changed := c
			edit(&changed)
			if next, err := contract.CommandHash(changed); err != nil || next == digest || contract.ValidateCommandForRequest(changed, f.request) == nil {
				t.Fatal("changed command matched the original request", err)
			}
		})
	}
	for name, replacement := range map[string]string{
		"unknown":   `"profileRevision":4,"target":"another.example.invalid"`,
		"duplicate": `"profileRevision":4,"profileRevision":5`,
		"case":      `"ProfileRevision":4`,
		"null":      `"profileRevision":null`,
		"fraction":  `"profileRevision":4.0`,
		"exponent":  `"profileRevision":4e0`,
		"string":    `"profileRevision":"4"`,
	} {
		t.Run(name, func(t *testing.T) {
			changed := strings.Replace(string(raw), `"profileRevision":4`, replacement, 1)
			if changed == string(raw) {
				t.Fatal("fixture did not mutate")
			}
			if result, err := contract.DecodeCommand([]byte(changed)); err == nil || result != (contract.Command{}) {
				t.Fatal("accepted an invalid nested command member")
			}
		})
	}
}

func TestAssignedRouteDiagnosticCanonicalVectorsCoverWireBoundaries(t *testing.T) {
	raw, err := contracts.Files.ReadFile("v1/support-assigned-route-diagnostic-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors struct {
		SchemaVersion int `json:"schemaVersion"`
		Cases         []struct {
			Name                string          `json:"name"`
			NowMs               int64           `json:"nowMs"`
			ExpectedCommandHash string          `json:"expectedCommandHash"`
			Command             json.RawMessage `json:"command"`
			Permit              json.RawMessage `json:"permit"`
		} `json:"cases"`
	}
	if identity.Decode(raw, &vectors, true) != nil || vectors.SchemaVersion != 1 || len(vectors.Cases) != 3 {
		t.Fatal("invalid or incomplete shared fixture")
	}
	for _, vector := range vectors.Cases {
		t.Run(vector.Name, func(t *testing.T) {
			c, err := contract.DecodeCommand(vector.Command)
			if err != nil {
				t.Fatal(err)
			}
			digest, err := contract.CommandHash(c)
			canonical, canonicalErr := policy.Canonical(vector.Command)
			if err != nil || canonicalErr != nil || digest != vector.ExpectedCommandHash || digest != identity.Hash(canonical) {
				t.Fatal("canonical command digest differs from the shared vector")
			}
			p, err := contract.DecodePermitClaims(vector.Permit)
			if err != nil || p.RequestHash != digest || p.IssuedAtMs != vector.NowMs || p.ExpiresAtMs != c.ExpiresAtMs ||
				p.TargetDevice != c.TargetDevice || p.KeyThumbprint != c.KeyThumbprint {
				t.Fatal("portable permit differs from the shared vector", err)
			}
			if vector.Name == "safe-integer-limit" && (c.RouteRef.PolicyRevision != contract.MaxInteger ||
				c.RouteRef.ProfileRevision != contract.MaxInteger || c.ExpiresAtMs != contract.MaxInteger) {
				t.Fatal("shared maximal revision or time lost precision")
			}
		})
	}
}

func diagnosticKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestAssignedRouteDiagnosticPermitFollowsCurrentPolicyAndAuthority(t *testing.T) {
	f := newRouteAssignmentFixture(t)
	f.payload.OfflineUntilMs = f.now.Add(90 * time.Second).UnixMilli()
	issued := f.sign(t)
	c, authority, operator := diagnosticAuthorityFixture(f)
	live, err := VerifyActiveRouteForPermit(issued, f.roots, f.active, c, authority, f.now)
	if err != nil || live.UntilMs != f.payload.OfflineUntilMs || live.RouteRef != c.RouteRef {
		t.Fatal("live authority failed to preserve the signed profile cutoff", err)
	}
	configKey, policyKey := diagnosticKey(t), diagnosticKey(t)
	configRoots := map[string]*ecdsa.PublicKey{"test-config-root": &configKey.PublicKey}
	policyRoots := map[string]*ecdsa.PublicKey{"test-policy-root": &policyKey.PublicKey}
	approval, err := policy.IssueSupportRouteDiagnosticApproval(c, operator, "test-config-root", configKey, f.now)
	if err != nil {
		t.Fatal(err)
	}
	permit, err := policy.IssueSupportRouteDiagnosticPermit(c, approval, configRoots, live, operator, "test-policy-root", policyKey, f.now)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := policy.VerifySupportRouteDiagnosticPermit(permit, approval, c, live, operator, configRoots, policyRoots, f.now)
	hash, _ := contract.CommandHash(c)
	if err != nil || claims.ExpiresAtMs != f.payload.OfflineUntilMs || claims.Scope != Action || claims.RequestHash != hash {
		t.Fatal("signed permit did not preserve the exact bounded assignment", err)
	}
	if _, err := policy.VerifySupportRouteDiagnosticPermit(permit, approval, c, live, operator, configRoots, policyRoots,
		time.UnixMilli(claims.ExpiresAtMs)); err == nil {
		t.Fatal("accepted permit at its exact deadline")
	}
	old := operator
	old.GrantIncarnation++
	if _, err := policy.VerifySupportRouteDiagnosticPermit(permit, approval, c, live, old, configRoots, policyRoots, f.now); err == nil {
		t.Fatal("a recreated operator grant replaced the original approval")
	}
	wrongDeviceBinding := authority
	wrongDeviceBinding.KeyThumbprint = identity.Hash([]byte("different device key"))
	if _, err := VerifyActiveRouteForPermit(issued, f.roots, f.active, c, wrongDeviceBinding, f.now); err == nil {
		t.Fatal("policy authorized a different current key")
	}
	wrongEpoch := c
	wrongEpoch.SecurityEpoch++
	newEpoch := authority
	newEpoch.SecurityEpoch++
	if _, err := VerifyActiveRouteForPermit(issued, f.roots, f.active, wrongEpoch, newEpoch, f.now); err == nil {
		t.Fatal("old policy authorized a changed epoch")
	}
	wrongRoute := live
	wrongRoute.RouteRef.ProfileRevision++
	if _, err := policy.VerifySupportRouteDiagnosticPermit(permit, approval, c, wrongRoute, operator, configRoots, policyRoots, f.now); err == nil {
		t.Fatal("permit switched to a different current profile")
	}
}

func TestAssignedRouteDiagnosticPermitSeparatesPurposesAndConfiguredRoots(t *testing.T) {
	f := newRouteAssignmentFixture(t)
	issued := f.sign(t)
	c, authority, operator := diagnosticAuthorityFixture(f)
	live, err := VerifyActiveRouteForPermit(issued, f.roots, f.active, c, authority, f.now)
	if err != nil {
		t.Fatal(err)
	}
	configKey, policyKey := diagnosticKey(t), diagnosticKey(t)
	configRoots := map[string]*ecdsa.PublicKey{"test-config-root": &configKey.PublicKey}
	policyRoots := map[string]*ecdsa.PublicKey{"test-policy-root": &policyKey.PublicKey}
	approval, err := policy.IssueSupportRouteDiagnosticApproval(c, operator, "test-config-root", configKey, f.now)
	if err != nil {
		t.Fatal(err)
	}
	foreign, err := policy.SignDiagnosticApproval(policy.DiagnosticApproval{WindowID: c.CommandID, TargetDevice: c.TargetDevice,
		BindingHash: c.AuthorizationBinding, RequestedBy: operator.RequesterHash, RequestedAtMs: c.RequestedAtMs,
		ApprovedAtMs: f.now.UnixMilli(), ExpiresAtMs: operator.UntilMs}, "test-config-root", configKey, f.now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := policy.IssueSupportRouteDiagnosticPermit(c, foreign, configRoots, live, operator, "test-policy-root", policyKey, f.now); err == nil {
		t.Fatal("a counters-only approval authorized a route check")
	}
	if _, err := policy.IssueSupportRouteDiagnosticPermit(c, approval, configRoots, live, operator, "test-policy-root", configKey, f.now); err == nil {
		t.Fatal("accepted the CONFIG public point under a different POLICY key ID")
	}
	if _, err := policy.IssueSupportRouteDiagnosticPermit(c, approval, configRoots, live, operator, "test-config-root", policyKey, f.now); err == nil {
		t.Fatal("accepted a shared key ID")
	}
	permit, err := policy.IssueSupportRouteDiagnosticPermit(c, approval, configRoots, live, operator, "test-policy-root", policyKey, f.now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := policy.VerifySupportRouteDiagnosticPermit(issued, approval, c, live, operator, configRoots, f.roots, f.now); err == nil {
		t.Fatal("an ordinary policy signature authorized a route check")
	}
	policyRoots["other-policy-root"] = &configKey.PublicKey
	if _, err := policy.VerifySupportRouteDiagnosticPermit(permit, approval, c, live, operator, configRoots, policyRoots, f.now); err == nil {
		t.Fatal("accepted overlapping trust sets outside the selected key ID")
	}
}
