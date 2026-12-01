package policy

import (
	"crypto/ecdsa"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/supportdiagnostic/contract"
)

type routeDiagnosticSigningFixture struct {
	reconnectSigningFixture
	request                  contract.Command
	actor                    contract.OperatorBinding
	current                  contract.LiveBinding
	firstConfig, firstPolicy string
}

func routeDiagnosticWitnesses(t *testing.T) routeDiagnosticSigningFixture {
	t.Helper()
	f := newReconnectSigningFixture(t)
	c := f.command
	command := contract.Command{SchemaVersion: 1, Action: contract.Action, CommandID: c.CommandID, TargetDevice: c.TargetDevice,
		KeyThumbprint: c.KeyThumbprint, AuthorizationBinding: c.AuthorizationBinding, SecurityEpoch: c.SecurityEpoch,
		RevocationFloor: c.RevocationFloor, RequestedAtMs: c.RequestedAtMs, ExpiresAtMs: c.ExpiresAtMs,
		RouteRef: contract.RouteReference{PolicyRevision: 4, ContentHash: strings.Repeat("0", 64), OutboundTag: "synthetic-outbound",
			ProfileID: "synthetic-profile", ProfileRevision: 2}}
	actor := contract.OperatorBinding(f.operator)
	current := contract.LiveBinding{ReconnectBinding: f.live, RouteRef: command.RouteRef, CheckCount: 2}
	a, err := IssueSupportRouteDiagnosticApproval(command, actor, "config", f.configKey, f.now.Add(-time.Second))
	if err != nil {
		t.Fatal(err)
	}
	p, err := IssueSupportRouteDiagnosticPermit(command, a, f.configRoots, current, actor, "policy", f.policyKey, f.now)
	if err != nil {
		t.Fatal(err)
	}
	return routeDiagnosticSigningFixture{f, command, actor, current, a, p}
}

func TestSupportRouteDiagnosticSigningCoversFirstScopedWitnesses(t *testing.T) {
	f := routeDiagnosticWitnesses(t)
	p, err := VerifySupportRouteDiagnosticPermit(f.firstPolicy, f.firstConfig, f.request, f.current, f.actor,
		f.configRoots, f.policyRoots, f.now)
	expected, hashErr := contract.CommandHash(f.request)
	if err != nil || hashErr != nil || p.RequestHash != expected || p.ExpiresAtMs != f.current.UntilMs ||
		p.IssuedAtMs != f.now.UnixMilli() || p.Scope != contract.Action {
		t.Fatal("signed scope or fixed deadline lost", err)
	}
	invalid := map[string]struct {
		permit, approval string
		config, policy   map[string]*ecdsa.PublicKey
		at               time.Time
	}{
		"no CONFIG roots":    {f.firstPolicy, f.firstConfig, nil, f.policyRoots, f.now},
		"invalid time":       {f.firstPolicy, f.firstConfig, f.configRoots, f.policyRoots, time.Time{}},
		"exclusive deadline": {f.firstPolicy, f.firstConfig, f.configRoots, f.policyRoots, time.UnixMilli(p.ExpiresAtMs)},
		"foreign permit":     {f.permit, f.firstConfig, f.configRoots, f.policyRoots, f.now},
		"foreign approval":   {f.firstPolicy, f.approval, f.configRoots, f.policyRoots, f.now},
		"shared root point":  {f.firstPolicy, f.firstConfig, f.configRoots, map[string]*ecdsa.PublicKey{"other": &f.configKey.PublicKey}, f.now},
	}
	for name, args := range invalid {
		t.Run(name, func(t *testing.T) {
			if _, err := VerifySupportRouteDiagnosticPermit(args.permit, args.approval, f.request, f.current, f.actor,
				args.config, args.policy, args.at); err != contract.ErrInvalid {
				t.Fatal("rejection used an incorrect outcome", err)
			}
		})
	}
}

func TestSupportRouteDiagnosticSigningRejectsInvalidAuthorityAndKeys(t *testing.T) {
	f := routeDiagnosticWitnesses(t)
	wrong := f.request
	wrong.Action = "runtime.status.v1"
	actor := f.actor
	actor.GrantIncarnation = 0
	for name, args := range map[string]struct {
		c      contract.Command
		member contract.OperatorBinding
		kid    string
		key    *ecdsa.PrivateKey
	}{
		"purpose":        {wrong, f.actor, "config", f.configKey},
		"invalid member": {f.request, actor, "config", f.configKey},
		"invalid key ID": {f.request, f.actor, "invalid key id", f.configKey},
		"missing signer": {f.request, f.actor, "config", nil},
	} {
		t.Run(name, func(t *testing.T) {
			if signed, err := IssueSupportRouteDiagnosticApproval(args.c, args.member, args.kid, args.key, f.now); signed != "" || err != contract.ErrInvalid {
				t.Fatal("invalid CONFIG input signed", err)
			}
		})
	}
	live := f.current
	live.RouteRef.ProfileRevision++
	for name, args := range map[string]struct {
		a, kid  string
		key     *ecdsa.PrivateKey
		current contract.LiveBinding
	}{
		"foreign approval":     {f.approval, "policy", f.policyKey, f.current},
		"changed active route": {f.firstConfig, "policy", f.policyKey, live},
		"invalid key ID":       {f.firstConfig, "invalid key id", f.policyKey, f.current},
		"CONFIG point":         {f.firstConfig, "policy", f.configKey, f.current},
		"shared key ID":        {f.firstConfig, "config", f.policyKey, f.current},
	} {
		t.Run(name, func(t *testing.T) {
			if signed, err := IssueSupportRouteDiagnosticPermit(f.request, args.a, f.configRoots, args.current, f.actor,
				args.kid, args.key, f.now); signed != "" || err != contract.ErrInvalid {
				t.Fatal("invalid POLICY input signed", err)
			}
		})
	}
}

func TestSupportRouteDiagnosticResultVerificationKeepsFirstWitness(t *testing.T) {
	f := routeDiagnosticWitnesses(t)
	requestHash, err := contract.CommandHash(f.request)
	if err != nil {
		t.Fatal(err)
	}
	result := contract.Result{SchemaVersion: 1, Action: contract.Action, CommandID: f.request.CommandID, RequestHash: requestHash,
		PermitHash: identity.Hash([]byte(f.firstPolicy)), Outcome: "UNKNOWN", Checks: []contract.CheckResult{
			{Outcome: "UNKNOWN", Code: "probe_unavailable"}, {Outcome: "SKIPPED", Code: "not_checked"}}}
	verify := func(raw []byte) (contract.Result, error) {
		return VerifySupportRouteDiagnosticResult(raw, f.firstPolicy, f.firstConfig, f.request, f.current, f.actor,
			f.configRoots, f.policyRoots, f.now)
	}
	raw, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := verify(raw); err != nil || got.PermitHash != result.PermitHash {
		t.Fatal("bound result failed", err)
	}
	if got, err := verify(append(raw, '1')); err != contract.ErrInvalid || got.Checks != nil {
		t.Fatal("trailing bytes accepted", err)
	}
	result.PermitHash = identity.Hash([]byte(f.permit))
	raw, err = json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := verify(raw); err != contract.ErrInvalid || got.Checks != nil {
		t.Fatal("other compact accepted", err)
	}
}
