package policy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
)

func supportStatusSigningFixture(t *testing.T) (supportstatus.Command, supportstatus.ApprovalClaims, time.Time) {
	t.Helper()
	raw, err := os.ReadFile("../../contracts/v1/support-status-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vector map[string]json.RawMessage
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatal(err)
	}
	var documents map[string]json.RawMessage
	if err := json.Unmarshal(vector["documents"], &documents); err != nil {
		t.Fatal(err)
	}
	command, err := supportstatus.DecodeCommand(documents["command"])
	if err != nil {
		t.Fatal(err)
	}
	approval, err := supportstatus.DecodeApprovalClaims(documents["approval"])
	if err != nil {
		t.Fatal(err)
	}
	var nowMs int64
	if err := json.Unmarshal(vector["nowMs"], &nowMs); err != nil {
		t.Fatal(err)
	}
	return command, approval, time.UnixMilli(nowMs)
}

func supportStatusSigningKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestSupportStatusSigningSeparatesApprovalAndPermitRoles(t *testing.T) {
	command, fixtureApproval, now := supportStatusSigningFixture(t)
	configKey, policyKey := supportStatusSigningKey(t), supportStatusSigningKey(t)
	configRoots := map[string]*ecdsa.PublicKey{"config": &configKey.PublicKey}
	policyRoots := map[string]*ecdsa.PublicKey{"policy": &policyKey.PublicKey}

	approvalUntil := command.ExpiresAtMs - 10_000
	approval, err := IssueSupportStatusApproval(command, fixtureApproval.RequestedBy, "config",
		configKey, approvalUntil, time.UnixMilli(now.UnixMilli()-1000))
	if err != nil {
		t.Fatal(err)
	}
	parsedApproval, err := VerifySupportStatusApproval(approval, command, fixtureApproval.RequestedBy, configRoots, now)
	if err != nil || parsedApproval.ExpiresAtMs != approvalUntil {
		t.Fatal("approval must be sealed by CONFIG within admin authority", err)
	}

	permit, err := IssueSupportStatusPermit(command, fixtureApproval.RequestedBy, approval,
		configRoots, "policy", policyKey, command.ExpiresAtMs, now)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := VerifySupportStatusPermit(permit, command, policyRoots, now)
	if err != nil || parsed.ExpiresAtMs != approvalUntil || parsed.RequestHash != fixtureApproval.RequestHash ||
		parsed.IssuedAtMs < parsedApproval.ApprovedAtMs {
		t.Fatal("permit must keep the verified approval and immutable request bounds", err)
	}
	if _, err := IssueSupportStatusPermit(command, command.AuthorizationBinding, approval, configRoots,
		"policy", policyKey, command.ExpiresAtMs, now); !errors.Is(err, supportstatus.ErrInvalid) {
		t.Fatal("approval with another stored requester was accepted")
	}
	if _, err := IssueSupportStatusPermit(command, fixtureApproval.RequestedBy, approval, configRoots,
		"policy", configKey, command.ExpiresAtMs, now); !errors.Is(err, supportstatus.ErrInvalid) {
		t.Fatal("CONFIG private key was accepted for POLICY permit signing")
	}
	if _, err := VerifySupportStatusPermit(permit, command, map[string]*ecdsa.PublicKey{"policy": &configKey.PublicKey}, now); !errors.Is(err, supportstatus.ErrInvalid) {
		t.Fatal("permit signature was accepted by a different verification key")
	}
	if _, err := VerifySupportStatusApproval(permit, command, fixtureApproval.RequestedBy, policyRoots, now); !errors.Is(err, supportstatus.ErrInvalid) {
		t.Fatal("device permit was accepted as CONFIG authorization")
	}
}

func TestSupportStatusSignedOfferRejectsForeignDomainAndChangedCommand(t *testing.T) {
	command, fixtureApproval, now := supportStatusSigningFixture(t)
	configKey, policyKey := supportStatusSigningKey(t), supportStatusSigningKey(t)
	configRoots := map[string]*ecdsa.PublicKey{"config": &configKey.PublicKey}
	policyRoots := map[string]*ecdsa.PublicKey{"policy": &policyKey.PublicKey}
	approval, err := IssueSupportStatusApproval(command, fixtureApproval.RequestedBy, "config",
		configKey, command.ExpiresAtMs, now)
	if err != nil {
		t.Fatal(err)
	}
	permit, err := IssueSupportStatusPermit(command, fixtureApproval.RequestedBy, approval, configRoots,
		"policy", policyKey, command.ExpiresAtMs, now)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := VerifySupportStatusPermit(permit, command, policyRoots, now)
	if err != nil {
		t.Fatal(err)
	}
	diagnostic, err := signSupportStatusClaims(doc, "policy", diagnosticPermitType, policyKey)
	if err != nil {
		t.Fatal(err)
	}
	changed := command
	changed.SecurityEpoch++
	for _, candidate := range []struct {
		name       string
		token      string
		expected   supportstatus.Command
		observedAt time.Time
	}{
		{"diagnostic-domain", diagnostic, command, now},
		{"changed-command", permit, changed, now},
		{"expiry", permit, command, time.UnixMilli(doc.ExpiresAtMs)},
	} {
		t.Run(candidate.name, func(t *testing.T) {
			if _, err := VerifySupportStatusPermit(candidate.token, candidate.expected, policyRoots,
				candidate.observedAt); !errors.Is(err, supportstatus.ErrInvalid) {
				t.Fatal("unbound or expired permit was accepted")
			}
		})
	}
	pretty, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	noncanonical, err := signDocument(pretty, "policy", supportstatus.PermitType, policyKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifySupportStatusPermit(noncanonical, command, policyRoots, now); !errors.Is(err, supportstatus.ErrInvalid) {
		t.Fatal("noncanonical signed permit was accepted")
	}
}
