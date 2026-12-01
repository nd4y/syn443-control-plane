package policy

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/supportarchive"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
)

type archiveSigningFixture struct {
	command                  supportarchive.Command
	operator                 supportarchive.OperatorBinding
	live                     supportarchive.LiveBinding
	now                      time.Time
	configKey, policyKey     *ecdsa.PrivateKey
	configRoots, policyRoots map[string]*ecdsa.PublicKey
	approval, permit         string
}

func newArchiveSigningFixture(t *testing.T) archiveSigningFixture {
	t.Helper()
	statusCommand, statusApproval, now := supportStatusSigningFixture(t)
	command := supportarchive.Command(statusCommand)
	command.Action, command.SecurityEpoch, command.RevocationFloor = supportarchive.UploadAction, 4, 2
	f := archiveSigningFixture{command: command, now: now,
		operator: supportarchive.OperatorBinding{RequesterHash: statusApproval.RequestedBy, GrantIncarnation: 7, UntilMs: command.ExpiresAtMs - 10_000},
		live: supportarchive.LiveBinding{TargetDevice: command.TargetDevice, KeyThumbprint: command.KeyThumbprint,
			AuthorizationBinding: command.AuthorizationBinding, SecurityEpoch: command.SecurityEpoch,
			RevocationFloor: command.RevocationFloor, UntilMs: command.ExpiresAtMs - 20_000},
		configKey: supportStatusSigningKey(t), policyKey: supportStatusSigningKey(t)}
	f.configRoots = map[string]*ecdsa.PublicKey{"config": &f.configKey.PublicKey}
	f.policyRoots = map[string]*ecdsa.PublicKey{"policy": &f.policyKey.PublicKey}
	var err error
	f.approval, err = IssueSupportArchiveApproval(f.command, f.operator, "config", f.configKey, now.Add(-time.Second))
	if err != nil {
		t.Fatal(err)
	}
	f.permit, err = IssueSupportArchivePermit(f.command, f.approval, f.configRoots, "policy", f.policyKey, f.live, f.operator, now)
	if err != nil {
		t.Fatal(err)
	}
	return f
}
func (f archiveSigningFixture) verify(now time.Time) (VerifiedSupportArchivePermit, error) {
	return VerifySupportArchivePermit(f.permit, f.approval, f.command, f.live, f.operator, f.configRoots, f.policyRoots, now)
}
func requireArchiveSigningInvalid(t *testing.T, err error) {
	t.Helper()
	if !errors.Is(err, supportarchive.ErrInvalid) {
		t.Fatalf("expected closed archive error, got %v", err)
	}
}

func TestSupportArchiveSigningSeparatesKeysAndClampsOriginalAuthority(t *testing.T) {
	f := newArchiveSigningFixture(t)
	approval, err := VerifySupportArchiveApproval(f.approval, f.command, f.operator, f.configRoots, f.now)
	if err != nil || approval.RequestGrantIncarnation != f.operator.GrantIncarnation || approval.ExpiresAtMs != f.operator.UntilMs {
		t.Fatal("CONFIG original authority binding changed", err)
	}
	verified, err := f.verify(f.now)
	hash, hashErr := supportarchive.CommandHash(f.command)
	if err != nil || hashErr != nil || verified.Claims.RequestHash != hash || verified.Claims.ExpiresAtMs != f.live.UntilMs ||
		verified.Claims.IssuedAtMs != f.now.UnixMilli() || verified.Claims.RequestedAtMs != f.command.RequestedAtMs {
		t.Fatal("POLICY did not retain original request and deadline", err)
	}
	for name, item := range map[string]struct {
		kid   string
		key   *ecdsa.PrivateKey
		roots map[string]*ecdsa.PublicKey
	}{
		"same point": {"policy", f.configKey, f.configRoots},
		"same ID":    {"config", f.policyKey, f.configRoots},
		"unselected CONFIG point": {"policy", f.policyKey, map[string]*ecdsa.PublicKey{
			"config": &f.configKey.PublicKey, "config-old": &f.policyKey.PublicKey}},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := IssueSupportArchivePermit(f.command, f.approval, item.roots, item.kid, item.key, f.live, f.operator, f.now)
			requireArchiveSigningInvalid(t, err)
		})
	}
	for _, roots := range []map[string]*ecdsa.PublicKey{
		{"policy": &f.policyKey.PublicKey, "config": &supportStatusSigningKey(t).PublicKey},
		{"policy": &f.policyKey.PublicKey, "policy-old": &f.configKey.PublicKey},
	} {
		_, err := VerifySupportArchivePermit(f.permit, f.approval, f.command, f.live, f.operator, f.configRoots, roots, f.now)
		requireArchiveSigningInvalid(t, err)
	}
	operator, live := f.operator, f.live
	operator.UntilMs, live.UntilMs = f.command.ExpiresAtMs+60_000, f.command.ExpiresAtMs+120_000
	permit, err := IssueSupportArchivePermit(f.command, f.approval, f.configRoots, "policy", f.policyKey, live, operator, f.now)
	if err != nil {
		t.Fatal(err)
	}
	verified, err = VerifySupportArchivePermit(permit, f.approval, f.command, live, operator, f.configRoots, f.policyRoots, f.now)
	if err != nil || verified.Claims.ExpiresAtMs != approval.ExpiresAtMs {
		t.Fatal("longer current authority extended the first CONFIG window", err)
	}
}

func TestSupportArchiveSigningRevalidatesOriginalRequesterAndHolder(t *testing.T) {
	f := newArchiveSigningFixture(t)
	for name, change := range map[string]func(*supportarchive.OperatorBinding){
		"requester": func(v *supportarchive.OperatorBinding) {
			v.RequesterHash = identity.Hash([]byte("synthetic other requester"))
		},
		"regrant":             func(v *supportarchive.OperatorBinding) { v.GrantIncarnation++ },
		"missing incarnation": func(v *supportarchive.OperatorBinding) { v.GrantIncarnation = 0 },
		"expired grant":       func(v *supportarchive.OperatorBinding) { v.UntilMs = f.now.UnixMilli() },
	} {
		t.Run(name, func(t *testing.T) {
			operator := f.operator
			change(&operator)
			_, err := VerifySupportArchiveApproval(f.approval, f.command, operator, f.configRoots, f.now)
			requireArchiveSigningInvalid(t, err)
			_, err = IssueSupportArchivePermit(f.command, f.approval, f.configRoots, "policy", f.policyKey, f.live, operator, f.now)
			requireArchiveSigningInvalid(t, err)
			_, err = VerifySupportArchivePermit(f.permit, f.approval, f.command, f.live, operator, f.configRoots, f.policyRoots, f.now)
			requireArchiveSigningInvalid(t, err)
		})
	}
	for name, change := range map[string]func(*supportarchive.LiveBinding){
		"device": func(v *supportarchive.LiveBinding) { v.TargetDevice = "syntheticOther01" },
		"key": func(v *supportarchive.LiveBinding) {
			v.KeyThumbprint = identity.Hash([]byte("synthetic other device key"))
		},
		"account": func(v *supportarchive.LiveBinding) {
			v.AuthorizationBinding = identity.Hash([]byte("synthetic other binding"))
		},
		"epoch":    func(v *supportarchive.LiveBinding) { v.SecurityEpoch++ },
		"floor":    func(v *supportarchive.LiveBinding) { v.RevocationFloor++ },
		"deadline": func(v *supportarchive.LiveBinding) { v.UntilMs = f.now.UnixMilli() },
	} {
		t.Run(name, func(t *testing.T) {
			live := f.live
			change(&live)
			_, err := IssueSupportArchivePermit(f.command, f.approval, f.configRoots, "policy", f.policyKey, live, f.operator, f.now)
			requireArchiveSigningInvalid(t, err)
			_, err = VerifySupportArchivePermit(f.permit, f.approval, f.command, live, f.operator, f.configRoots, f.policyRoots, f.now)
			requireArchiveSigningInvalid(t, err)
		})
	}
}

func TestSupportArchiveSigningRejectsOtherSupportPurposes(t *testing.T) {
	f := newArchiveSigningFixture(t)
	verified, err := f.verify(f.now)
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{supportstatus.PermitType, supportstatus.ReconnectPermitType, diagnosticPermitType, supportarchive.ApprovalType} {
		token, err := signSupportStatusClaims(verified.Claims, "policy", kind, f.policyKey)
		if err != nil {
			t.Fatal(err)
		}
		_, err = VerifySupportArchivePermit(token, f.approval, f.command, f.live, f.operator, f.configRoots, f.policyRoots, f.now)
		requireArchiveSigningInvalid(t, err)
	}
	for _, scope := range []string{supportstatus.Action, supportstatus.ReconnectAction, "technical-counters.v1", "runtime.shell.v1"} {
		claims := verified.Claims
		claims.Scope = scope
		token, err := signSupportStatusClaims(claims, "policy", supportarchive.PermitType, f.policyKey)
		if err != nil {
			t.Fatal(err)
		}
		_, err = VerifySupportArchivePermit(token, f.approval, f.command, f.live, f.operator, f.configRoots, f.policyRoots, f.now)
		requireArchiveSigningInvalid(t, err)
	}
	approval, err := VerifySupportArchiveApproval(f.approval, f.command, f.operator, f.configRoots, f.now)
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{supportstatus.ApprovalType, supportstatus.ReconnectApprovalType, diagnosticApprovalType, supportarchive.PermitType} {
		token, err := signSupportStatusClaims(approval, "config", kind, f.configKey)
		if err != nil {
			t.Fatal(err)
		}
		_, err = IssueSupportArchivePermit(f.command, token, f.configRoots, "policy", f.policyKey, f.live, f.operator, f.now)
		requireArchiveSigningInvalid(t, err)
	}
	approval.Audience = diagnosticApprovalAudience
	wrongAudience, err := signSupportStatusClaims(approval, "config", supportarchive.ApprovalType, f.configKey)
	if err != nil {
		t.Fatal(err)
	}
	_, err = VerifySupportArchiveApproval(wrongAudience, f.command, f.operator, f.configRoots, f.now)
	requireArchiveSigningInvalid(t, err)
	statusCommand := supportstatus.Command(f.command)
	statusCommand.Action = supportstatus.Action
	if _, err := VerifySupportStatusPermit(f.permit, statusCommand, f.policyRoots, f.now); err == nil {
		t.Fatal("archive permit became a status permission")
	}
	reconnect := supportstatus.ReconnectCommand(f.command)
	reconnect.Action = supportstatus.ReconnectAction
	if _, err := VerifySupportReconnectPermit(f.permit, reconnect, supportstatus.ReconnectBinding(f.live), f.policyRoots, f.now); err == nil {
		t.Fatal("archive permit became a reconnect permission")
	}
}

// Deliberately signs arbitrary header bytes for negative verification cases.
// Production continues using the existing canonical signDocument primitive.
func archiveTestEnvelope(t *testing.T, header, payload []byte, key *ecdsa.PrivateKey) string {
	t.Helper()
	encoding := base64.RawURLEncoding
	input := encoding.EncodeToString(header) + "." + encoding.EncodeToString(payload)
	hash := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, key, hash[:])
	if err != nil {
		t.Fatal(err)
	}
	signature := make([]byte, 64)
	r.FillBytes(signature[:32])
	s.FillBytes(signature[32:])
	return input + "." + encoding.EncodeToString(signature)
}

func TestSupportArchiveSigningRequiresCanonicalExactDocuments(t *testing.T) {
	f := newArchiveSigningFixture(t)
	for _, approval := range []bool{false, true} {
		token, key, kind, kid := f.permit, f.policyKey, supportarchive.PermitType, "policy"
		if approval {
			token, key, kind, kid = f.approval, f.configKey, supportarchive.ApprovalType, "config"
		}
		parts := strings.Split(token, ".")
		header, err := base64.RawURLEncoding.DecodeString(parts[0])
		if err != nil {
			t.Fatal(err)
		}
		payload, err := base64.RawURLEncoding.DecodeString(parts[1])
		if err != nil {
			t.Fatal(err)
		}
		canonical, err := Canonical(payload)
		if err != nil || !bytes.Equal(canonical, payload) || string(header) != fmt.Sprintf(`{"alg":"ES256","kid":%q,"typ":%q}`, kid, kind) {
			t.Fatal("signer changed exact canonical bytes")
		}
		var fields map[string]json.RawMessage
		if json.Unmarshal(payload, &fields) != nil {
			t.Fatal("invalid generated claims")
		}
		fields["parameters"] = json.RawMessage(`{"upload":"automatic"}`)
		extra, err := signSupportStatusClaims(fields, kid, kind, key)
		if err != nil {
			t.Fatal(err)
		}
		signature, _ := base64.RawURLEncoding.DecodeString(parts[2])
		signature[0] ^= 1
		for name, altered := range map[string]string{
			"pretty header":    archiveTestEnvelope(t, append([]byte(" "), header...), payload, key),
			"pretty payload":   archiveTestEnvelope(t, header, append([]byte(" "), payload...), key),
			"extra header":     archiveTestEnvelope(t, []byte(fmt.Sprintf(`{"alg":"ES256","jku":"https://synthetic.example.invalid","kid":%q,"typ":%q}`, kid, kind)), payload, key),
			"duplicate header": archiveTestEnvelope(t, []byte(fmt.Sprintf(`{"alg":"ES256","alg":"ES256","kid":%q,"typ":%q}`, kid, kind)), payload, key),
			"open claims":      extra, "tampered signature": parts[0] + "." + parts[1] + "." + base64.RawURLEncoding.EncodeToString(signature),
			"padded encoding": token + "=", "empty": "", "oversize": strings.Repeat("a", supportarchive.MaxSignedBytes+1),
		} {
			t.Run(fmt.Sprintf("approval=%t/%s", approval, name), func(t *testing.T) {
				permit, firstApproval := f.permit, f.approval
				if approval {
					firstApproval = altered
				} else {
					permit = altered
				}
				_, err := VerifySupportArchivePermit(permit, firstApproval, f.command, f.live, f.operator, f.configRoots, f.policyRoots, f.now)
				requireArchiveSigningInvalid(t, err)
			})
		}
	}
}

func TestSupportArchiveSigningEnforcesOriginalWindowAtEveryVerification(t *testing.T) {
	f := newArchiveSigningFixture(t)
	for _, now := range []time.Time{f.now.Add(-time.Millisecond), time.UnixMilli(f.live.UntilMs),
		time.UnixMilli(f.live.UntilMs + 1), time.Time{}, time.UnixMilli(supportstatus.MaxInteger + 1)} {
		_, err := f.verify(now)
		requireArchiveSigningInvalid(t, err)
	}
	if _, err := f.verify(time.UnixMilli(f.live.UntilMs - 1)); err != nil {
		t.Fatal("first permit rejected before its exact deadline", err)
	}
	for _, now := range []time.Time{time.UnixMilli(f.command.RequestedAtMs - 1), time.UnixMilli(f.operator.UntilMs)} {
		_, err := IssueSupportArchiveApproval(f.command, f.operator, "config", f.configKey, now)
		requireArchiveSigningInvalid(t, err)
	}
	for _, age := range []time.Duration{179 * time.Second, 180 * time.Second} {
		_, err := IssueSupportArchivePermit(f.command, f.approval, f.configRoots, "policy", f.policyKey, f.live, f.operator, f.now.Add(age))
		if (err == nil) != (age == 179*time.Second) {
			t.Fatal("CONFIG signing-age boundary changed")
		}
	}
	command := f.command
	command.ExpiresAtMs += 1000
	_, err := VerifySupportArchivePermit(f.permit, f.approval, command, f.live, f.operator, f.configRoots, f.policyRoots, f.now)
	requireArchiveSigningInvalid(t, err)
	approval, err := VerifySupportArchiveApproval(f.approval, f.command, f.operator, f.configRoots, f.now)
	if err != nil {
		t.Fatal(err)
	}
	approval.ExpiresAtMs = f.live.UntilMs - 1
	shorter, err := signSupportStatusClaims(approval, "config", supportarchive.ApprovalType, f.configKey)
	if err != nil {
		t.Fatal(err)
	}
	_, err = VerifySupportArchivePermit(f.permit, shorter, f.command, f.live, f.operator, f.configRoots, f.policyRoots, f.now)
	requireArchiveSigningInvalid(t, err)
}

func TestSupportArchiveSigningRejectsMalformedAndForeignTrustWithoutPanic(t *testing.T) {
	f := newArchiveSigningFixture(t)
	foreign := supportStatusSigningKey(t)
	for _, keys := range []struct{ config, policy map[string]*ecdsa.PublicKey }{
		{nil, f.policyRoots}, {f.configRoots, nil},
		{map[string]*ecdsa.PublicKey{"config": &foreign.PublicKey}, f.policyRoots},
		{f.configRoots, map[string]*ecdsa.PublicKey{"policy": &foreign.PublicKey}},
		{map[string]*ecdsa.PublicKey{"unknown-config": &f.configKey.PublicKey}, f.policyRoots},
		{f.configRoots, map[string]*ecdsa.PublicKey{"unknown-policy": &f.policyKey.PublicKey}},
	} {
		_, err := VerifySupportArchivePermit(f.permit, f.approval, f.command, f.live, f.operator, keys.config, keys.policy, f.now)
		requireArchiveSigningInvalid(t, err)
	}
	for name, key := range map[string]*ecdsa.PublicKey{
		"nil": nil, "missing curve": {X: f.configKey.X, Y: f.configKey.Y},
		"wrong curve":         {Curve: elliptic.P384(), X: f.configKey.X, Y: f.configKey.Y},
		"missing coordinates": {Curve: elliptic.P256()}, "off curve": {Curve: elliptic.P256(), X: big.NewInt(0), Y: big.NewInt(0)},
	} {
		t.Run(name, func(t *testing.T) {
			for _, selected := range []bool{false, true} {
				configRoots := map[string]*ecdsa.PublicKey{"config": &f.configKey.PublicKey}
				policyRoots := map[string]*ecdsa.PublicKey{"policy": &f.policyKey.PublicKey}
				if selected {
					configRoots["config"], policyRoots["policy"] = key, key
				} else {
					configRoots["config-old"], policyRoots["policy-old"] = key, key
				}
				_, err := IssueSupportArchivePermit(f.command, f.approval, configRoots, "policy", f.policyKey, f.live, f.operator, f.now)
				requireArchiveSigningInvalid(t, err)
				_, err = VerifySupportArchivePermit(f.permit, f.approval, f.command, f.live, f.operator, configRoots, f.policyRoots, f.now)
				requireArchiveSigningInvalid(t, err)
				_, err = VerifySupportArchivePermit(f.permit, f.approval, f.command, f.live, f.operator, f.configRoots, policyRoots, f.now)
				requireArchiveSigningInvalid(t, err)
			}
		})
	}
	for name, mutate := range map[string]func(*ecdsa.PrivateKey){
		"nil coordinates": func(key *ecdsa.PrivateKey) { key.X = nil }, "nil scalar": func(key *ecdsa.PrivateKey) { key.D = nil },
		"zero scalar":         func(key *ecdsa.PrivateKey) { key.D = big.NewInt(0) },
		"out of range scalar": func(key *ecdsa.PrivateKey) { key.D = new(big.Int).Set(elliptic.P256().Params().N) },
		"mismatched public":   func(key *ecdsa.PrivateKey) { key.PublicKey = f.configKey.PublicKey },
	} {
		t.Run(name, func(t *testing.T) {
			key := *f.policyKey
			mutate(&key)
			_, err := IssueSupportArchiveApproval(f.command, f.operator, "config", &key, f.now)
			requireArchiveSigningInvalid(t, err)
			_, err = IssueSupportArchivePermit(f.command, f.approval, f.configRoots, "policy", &key, f.live, f.operator, f.now)
			requireArchiveSigningInvalid(t, err)
		})
	}
	_, err := IssueSupportArchiveApproval(f.command, f.operator, "config", nil, f.now)
	requireArchiveSigningInvalid(t, err)
	_, err = IssueSupportArchivePermit(f.command, f.approval, f.configRoots, "policy", nil, f.live, f.operator, f.now)
	requireArchiveSigningInvalid(t, err)
}

func TestSupportArchiveSigningReturnsExactDigestsWithoutOperatorProof(t *testing.T) {
	f := newArchiveSigningFixture(t)
	first, err := f.verify(f.now)
	if err != nil || first.PermitHash != identity.Hash([]byte(f.permit)) || first.ApprovalHash != identity.Hash([]byte(f.approval)) {
		t.Fatal("verified metadata lost exact original compact bytes", err)
	}
	again, err := f.verify(f.now.Add(time.Millisecond))
	if err != nil || again != first {
		t.Fatal("verification replaced immutable first metadata", err)
	}
	raw, err := json.Marshal(first)
	var fields map[string]json.RawMessage
	if err != nil || json.Unmarshal(raw, &fields) != nil || len(fields) != 3 ||
		fields["Claims"] == nil || fields["PermitHash"] == nil || fields["ApprovalHash"] == nil || len(raw) > supportarchive.MaxDocumentBytes {
		t.Fatal("server verification metadata has an open shape", err)
	}
	for _, forbidden := range []string{f.approval, f.permit, f.operator.RequesterHash, "requestedBy", "requestGrantIncarnation"} {
		if bytes.Contains(raw, []byte(forbidden)) {
			t.Fatal("server verification returned original operator proof")
		}
	}
	if fmt.Sprint(first) != "VerifiedSupportArchivePermit([redacted])" || fmt.Sprintf("%#v", first) != first.String() {
		t.Fatal("verified archive authority has an open log representation")
	}
}
