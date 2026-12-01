package policy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/json"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
)

type reconnectSigningFixture struct {
	command                  supportstatus.ReconnectCommand
	operator                 supportstatus.ReconnectOperatorBinding
	live                     supportstatus.ReconnectBinding
	now                      time.Time
	configKey, policyKey     *ecdsa.PrivateKey
	configRoots, policyRoots map[string]*ecdsa.PublicKey
	approval, permit         string
}

func newReconnectSigningFixture(t *testing.T) reconnectSigningFixture {
	t.Helper()
	statusCommand, statusApproval, now := supportStatusSigningFixture(t)
	command := supportstatus.ReconnectCommand(statusCommand)
	command.Action = supportstatus.ReconnectAction
	command.SecurityEpoch, command.RevocationFloor = 4, 2
	f := reconnectSigningFixture{
		command: command, now: now,
		operator: supportstatus.ReconnectOperatorBinding{
			RequesterHash: statusApproval.RequestedBy, GrantIncarnation: 7, UntilMs: command.ExpiresAtMs - 10_000,
		},
		live: supportstatus.ReconnectBinding{
			TargetDevice: command.TargetDevice, KeyThumbprint: command.KeyThumbprint,
			AuthorizationBinding: command.AuthorizationBinding, SecurityEpoch: command.SecurityEpoch,
			RevocationFloor: command.RevocationFloor, UntilMs: command.ExpiresAtMs - 20_000,
		},
		configKey: supportStatusSigningKey(t), policyKey: supportStatusSigningKey(t),
	}
	f.configRoots = map[string]*ecdsa.PublicKey{"config": &f.configKey.PublicKey}
	f.policyRoots = map[string]*ecdsa.PublicKey{"policy": &f.policyKey.PublicKey}
	var err error
	f.approval, err = IssueSupportReconnectApproval(f.command, f.operator, "config", f.configKey, now.Add(-time.Second))
	if err != nil {
		t.Fatal(err)
	}
	f.permit, err = IssueSupportReconnectPermit(f.command, f.approval, f.configRoots, "policy", f.policyKey, f.live, f.operator, now)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func requireReconnectSigningInvalid(t *testing.T, err error) {
	t.Helper()
	if !errors.Is(err, supportstatus.ErrInvalid) {
		t.Fatalf("expected closed invalid error, got %v", err)
	}
}

func TestSupportReconnectSigningSeparatesRolesAndClampsAuthority(t *testing.T) {
	f := newReconnectSigningFixture(t)
	a, err := VerifySupportReconnectApproval(f.approval, f.command, f.operator, f.configRoots, f.now)
	if err != nil || a.RequestGrantIncarnation != f.operator.GrantIncarnation || a.ExpiresAtMs != f.operator.UntilMs {
		t.Fatal("CONFIG approval lost its original grant or deadline")
	}
	p, err := VerifySupportReconnectPermit(f.permit, f.command, f.live, f.policyRoots, f.now)
	hash, hashErr := supportstatus.ReconnectRequestHash(f.command)
	if err != nil || hashErr != nil || p.RequestHash != hash || p.ExpiresAtMs != f.live.UntilMs ||
		p.RequestedAtMs != f.command.RequestedAtMs || p.IssuedAtMs != f.now.UnixMilli() {
		t.Fatal("POLICY permit lost its immutable request or authority deadline")
	}
	t.Run("selected CONFIG key cannot sign POLICY", func(t *testing.T) {
		_, err := IssueSupportReconnectPermit(f.command, f.approval, f.configRoots, "policy", f.configKey, f.live, f.operator, f.now)
		requireReconnectSigningInvalid(t, err)
	})
	t.Run("any CONFIG root cannot sign POLICY", func(t *testing.T) {
		roots := map[string]*ecdsa.PublicKey{"config": &f.configKey.PublicKey, "other-config": &f.policyKey.PublicKey}
		_, err := IssueSupportReconnectPermit(f.command, f.approval, roots, "policy", f.policyKey, f.live, f.operator, f.now)
		requireReconnectSigningInvalid(t, err)
	})
	t.Run("missing POLICY signer", func(t *testing.T) {
		_, err := IssueSupportReconnectPermit(f.command, f.approval, f.configRoots, "policy", nil, f.live, f.operator, f.now)
		requireReconnectSigningInvalid(t, err)
	})
	t.Run("command remains the maximum lifetime", func(t *testing.T) {
		operator, live := f.operator, f.live
		operator.UntilMs, live.UntilMs = f.command.ExpiresAtMs+60_000, f.command.ExpiresAtMs+120_000
		approval, err := IssueSupportReconnectApproval(f.command, operator, "config", f.configKey, f.now)
		if err != nil {
			t.Fatal(err)
		}
		permit, err := IssueSupportReconnectPermit(f.command, approval, f.configRoots, "policy", f.policyKey, live, operator, f.now)
		if err != nil {
			t.Fatal(err)
		}
		claims, err := VerifySupportReconnectPermit(permit, f.command, live, f.policyRoots, f.now)
		if err != nil || claims.ExpiresAtMs != f.command.ExpiresAtMs {
			t.Fatal("signer extended original command expiry")
		}
	})
	t.Run("longer current grant cannot extend original approval", func(t *testing.T) {
		operator, live := f.operator, f.live
		operator.UntilMs, live.UntilMs = f.command.ExpiresAtMs+60_000, f.command.ExpiresAtMs+120_000
		permit, err := IssueSupportReconnectPermit(f.command, f.approval, f.configRoots, "policy", f.policyKey, live, operator, f.now)
		if err != nil {
			t.Fatal(err)
		}
		claims, err := VerifySupportReconnectPermit(permit, f.command, live, f.policyRoots, f.now)
		if err != nil || claims.ExpiresAtMs != a.ExpiresAtMs {
			t.Fatal("signer extended first CONFIG approval expiry")
		}
	})
}

func TestSupportReconnectSigningRevalidatesOriginalOperator(t *testing.T) {
	f := newReconnectSigningFixture(t)
	cases := map[string]func(*supportstatus.ReconnectOperatorBinding){
		"different requester":   func(v *supportstatus.ReconnectOperatorBinding) { v.RequesterHash = f.command.KeyThumbprint },
		"regranted incarnation": func(v *supportstatus.ReconnectOperatorBinding) { v.GrantIncarnation++ },
		"shortened grant":       func(v *supportstatus.ReconnectOperatorBinding) { v.UntilMs-- },
		"expired grant":         func(v *supportstatus.ReconnectOperatorBinding) { v.UntilMs = f.now.UnixMilli() },
		"absent authority":      func(v *supportstatus.ReconnectOperatorBinding) { *v = supportstatus.ReconnectOperatorBinding{} },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			operator := f.operator
			mutate(&operator)
			_, err := VerifySupportReconnectApproval(f.approval, f.command, operator, f.configRoots, f.now)
			requireReconnectSigningInvalid(t, err)
			_, err = IssueSupportReconnectPermit(f.command, f.approval, f.configRoots, "policy", f.policyKey, f.live, operator, f.now)
			requireReconnectSigningInvalid(t, err)
		})
	}
}

func TestSupportReconnectSigningRequiresCurrentHolderBinding(t *testing.T) {
	f := newReconnectSigningFixture(t)
	cases := map[string]func(*supportstatus.ReconnectBinding){
		"different device":      func(v *supportstatus.ReconnectBinding) { v.TargetDevice = "device-test-0002" },
		"rotated key":           func(v *supportstatus.ReconnectBinding) { v.KeyThumbprint = f.command.CommandID },
		"changed authorization": func(v *supportstatus.ReconnectBinding) { v.AuthorizationBinding = f.command.CommandID },
		"changed epoch":         func(v *supportstatus.ReconnectBinding) { v.SecurityEpoch++ },
		"changed floor":         func(v *supportstatus.ReconnectBinding) { v.RevocationFloor++ },
		"expired authority":     func(v *supportstatus.ReconnectBinding) { v.UntilMs = f.now.UnixMilli() },
		"absent authority":      func(v *supportstatus.ReconnectBinding) { *v = supportstatus.ReconnectBinding{} },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			live := f.live
			mutate(&live)
			_, err := VerifySupportReconnectPermit(f.permit, f.command, live, f.policyRoots, f.now)
			requireReconnectSigningInvalid(t, err)
			_, err = IssueSupportReconnectPermit(f.command, f.approval, f.configRoots, "policy", f.policyKey, live, f.operator, f.now)
			requireReconnectSigningInvalid(t, err)
		})
	}
	t.Run("shortened live deadline invalidates old permit", func(t *testing.T) {
		live := f.live
		live.UntilMs--
		_, err := VerifySupportReconnectPermit(f.permit, f.command, live, f.policyRoots, f.now)
		requireReconnectSigningInvalid(t, err)
	})
}

func TestSupportReconnectSigningRejectsStatusAndPurposeSubstitution(t *testing.T) {
	f := newReconnectSigningFixture(t)
	a, err := VerifySupportReconnectApproval(f.approval, f.command, f.operator, f.configRoots, f.now)
	if err != nil {
		t.Fatal(err)
	}
	p, err := VerifySupportReconnectPermit(f.permit, f.command, f.live, f.policyRoots, f.now)
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{supportstatus.ApprovalType, supportstatus.ReconnectPermitType} {
		t.Run("approval rejects "+kind, func(t *testing.T) {
			token, err := signSupportStatusClaims(a, "config", kind, f.configKey)
			if err != nil {
				t.Fatal(err)
			}
			_, err = VerifySupportReconnectApproval(token, f.command, f.operator, f.configRoots, f.now)
			requireReconnectSigningInvalid(t, err)
		})
	}
	for _, kind := range []string{supportstatus.PermitType, supportstatus.ReconnectApprovalType, "syn443-diagnostic-permit+jws"} {
		t.Run("permit rejects "+kind, func(t *testing.T) {
			token, err := signSupportStatusClaims(p, "policy", kind, f.policyKey)
			if err != nil {
				t.Fatal(err)
			}
			_, err = VerifySupportReconnectPermit(token, f.command, f.live, f.policyRoots, f.now)
			requireReconnectSigningInvalid(t, err)
		})
	}
	t.Run("status verifier rejects reconnect domains", func(t *testing.T) {
		command := supportstatus.Command(f.command)
		command.Action = supportstatus.Action
		_, err := VerifySupportStatusApproval(f.approval, command, f.operator.RequesterHash, f.configRoots, f.now)
		requireReconnectSigningInvalid(t, err)
		_, err = VerifySupportStatusPermit(f.permit, command, f.policyRoots, f.now)
		requireReconnectSigningInvalid(t, err)
	})
	t.Run("correct approval type cannot carry status audience", func(t *testing.T) {
		a.Audience = supportstatus.ApprovalAudience
		token, err := signSupportStatusClaims(a, "config", supportstatus.ReconnectApprovalType, f.configKey)
		if err != nil {
			t.Fatal(err)
		}
		_, err = VerifySupportReconnectApproval(token, f.command, f.operator, f.configRoots, f.now)
		requireReconnectSigningInvalid(t, err)
	})
	for name, mutate := range map[string]func(*supportstatus.ReconnectPermitClaims){
		"status audience":   func(v *supportstatus.ReconnectPermitClaims) { v.Audience = supportstatus.PermitAudience },
		"status action":     func(v *supportstatus.ReconnectPermitClaims) { v.Scope = supportstatus.Action },
		"executable action": func(v *supportstatus.ReconnectPermitClaims) { v.Scope = "runtime.reconnect.execute.v1" },
	} {
		t.Run(name, func(t *testing.T) {
			claims := p
			mutate(&claims)
			token, err := signSupportStatusClaims(claims, "policy", supportstatus.ReconnectPermitType, f.policyKey)
			if err != nil {
				t.Fatal(err)
			}
			_, err = VerifySupportReconnectPermit(token, f.command, f.live, f.policyRoots, f.now)
			requireReconnectSigningInvalid(t, err)
		})
	}
}

func TestSupportReconnectSigningRejectsWrongSignaturesAndOpenPayloads(t *testing.T) {
	f := newReconnectSigningFixture(t)
	foreignKey := supportStatusSigningKey(t)
	_, err := VerifySupportReconnectApproval(f.approval, f.command, f.operator, map[string]*ecdsa.PublicKey{"config": &foreignKey.PublicKey}, f.now)
	requireReconnectSigningInvalid(t, err)
	_, err = VerifySupportReconnectPermit(f.permit, f.command, f.live, map[string]*ecdsa.PublicKey{"policy": &foreignKey.PublicKey}, f.now)
	requireReconnectSigningInvalid(t, err)
	_, err = IssueSupportReconnectPermit(f.command, f.approval, nil, "policy", f.policyKey, f.live, f.operator, f.now)
	requireReconnectSigningInvalid(t, err)
	p, err := VerifySupportReconnectPermit(f.permit, f.command, f.live, f.policyRoots, f.now)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	fields["parameters"] = json.RawMessage(`{"operation":"reconnect"}`)
	extra, err := signSupportStatusClaims(fields, "policy", supportstatus.ReconnectPermitType, f.policyKey)
	if err != nil {
		t.Fatal(err)
	}
	pretty, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	noncanonical, err := signDocument(pretty, "policy", supportstatus.ReconnectPermitType, f.policyKey)
	if err != nil {
		t.Fatal(err)
	}
	for name, token := range map[string]string{
		"unknown parameters": extra, "noncanonical": noncanonical,
		"empty": "", "oversize": strings.Repeat("a", supportstatus.MaxSignedBytes+1),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := VerifySupportReconnectPermit(token, f.command, f.live, f.policyRoots, f.now)
			requireReconnectSigningInvalid(t, err)
		})
	}
}

func TestSupportReconnectSigningEnforcesExpiryAndImmutableRequest(t *testing.T) {
	f := newReconnectSigningFixture(t)
	t.Run("approval cannot precede request", func(t *testing.T) {
		_, err := IssueSupportReconnectApproval(f.command, f.operator, "config", f.configKey, time.UnixMilli(f.command.RequestedAtMs-1))
		requireReconnectSigningInvalid(t, err)
	})
	t.Run("approval exact expiry", func(t *testing.T) {
		now := time.UnixMilli(f.operator.UntilMs)
		_, err := VerifySupportReconnectApproval(f.approval, f.command, f.operator, f.configRoots, now)
		requireReconnectSigningInvalid(t, err)
		_, err = IssueSupportReconnectPermit(f.command, f.approval, f.configRoots, "policy", f.policyKey, f.live, f.operator, now)
		requireReconnectSigningInvalid(t, err)
	})
	t.Run("old CONFIG assertion cannot mint a fresh permit", func(t *testing.T) {
		_, err := IssueSupportReconnectPermit(f.command, f.approval, f.configRoots, "policy", f.policyKey, f.live, f.operator, f.now.Add(180*time.Second))
		requireReconnectSigningInvalid(t, err)
	})
	t.Run("permit not yet issued", func(t *testing.T) {
		_, err := VerifySupportReconnectPermit(f.permit, f.command, f.live, f.policyRoots, f.now.Add(-time.Millisecond))
		requireReconnectSigningInvalid(t, err)
	})
	t.Run("permit exact expiry", func(t *testing.T) {
		_, err := VerifySupportReconnectPermit(f.permit, f.command, f.live, f.policyRoots, time.UnixMilli(f.live.UntilMs))
		requireReconnectSigningInvalid(t, err)
	})
	t.Run("same command ID with changed expiry", func(t *testing.T) {
		command := f.command
		command.ExpiresAtMs += 1000
		_, err := VerifySupportReconnectApproval(f.approval, command, f.operator, f.configRoots, f.now)
		requireReconnectSigningInvalid(t, err)
		_, err = VerifySupportReconnectPermit(f.permit, command, f.live, f.policyRoots, f.now)
		requireReconnectSigningInvalid(t, err)
	})
}

func TestSupportReconnectSigningRejectsMalformedKeysWithoutPanic(t *testing.T) {
	f := newReconnectSigningFixture(t)
	badRoots := map[string]*ecdsa.PublicKey{
		"nil":                 nil,
		"missing curve":       {X: f.configKey.X, Y: f.configKey.Y},
		"wrong curve":         {Curve: elliptic.P384(), X: f.configKey.X, Y: f.configKey.Y},
		"missing coordinates": {Curve: elliptic.P256()},
		"off curve":           {Curve: elliptic.P256(), X: big.NewInt(0), Y: big.NewInt(0)},
	}
	for name, key := range badRoots {
		t.Run("root "+name, func(t *testing.T) {
			for _, selected := range []bool{true, false} {
				configRoots := map[string]*ecdsa.PublicKey{"config": &f.configKey.PublicKey}
				policyRoots := map[string]*ecdsa.PublicKey{"policy": &f.policyKey.PublicKey}
				if selected {
					configRoots["config"], policyRoots["policy"] = key, key
				} else {
					configRoots["other"], policyRoots["other"] = key, key
				}
				_, err := VerifySupportReconnectApproval(f.approval, f.command, f.operator, configRoots, f.now)
				requireReconnectSigningInvalid(t, err)
				_, err = IssueSupportReconnectPermit(f.command, f.approval, configRoots, "policy", f.policyKey, f.live, f.operator, f.now)
				requireReconnectSigningInvalid(t, err)
				_, err = VerifySupportReconnectPermit(f.permit, f.command, f.live, policyRoots, f.now)
				requireReconnectSigningInvalid(t, err)
			}
		})
	}
	privateCases := map[string]func(*ecdsa.PrivateKey){
		"missing coordinates":   func(key *ecdsa.PrivateKey) { key.X = nil },
		"missing scalar":        func(key *ecdsa.PrivateKey) { key.D = nil },
		"zero scalar":           func(key *ecdsa.PrivateKey) { key.D = big.NewInt(0) },
		"out of range scalar":   func(key *ecdsa.PrivateKey) { key.D = new(big.Int).Set(elliptic.P256().Params().N) },
		"mismatched public key": func(key *ecdsa.PrivateKey) { key.PublicKey = f.configKey.PublicKey },
	}
	for name, mutate := range privateCases {
		t.Run("signer "+name, func(t *testing.T) {
			key := *f.policyKey
			mutate(&key)
			_, err := IssueSupportReconnectApproval(f.command, f.operator, "config", &key, f.now)
			requireReconnectSigningInvalid(t, err)
			_, err = IssueSupportReconnectPermit(f.command, f.approval, f.configRoots, "policy", &key, f.live, f.operator, f.now)
			requireReconnectSigningInvalid(t, err)
		})
	}
}
