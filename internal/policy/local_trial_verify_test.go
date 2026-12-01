package policy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/contracts"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/localtrial"
)

func localTrialFixture(t *testing.T) (localtrial.Trial, localtrial.PermitClaims, localtrial.CurrentBinding, localtrial.Window, *ecdsa.PrivateKey) {
	t.Helper()
	raw, err := contracts.Files.ReadFile("v1/local-trial-vectors.json")
	var f struct {
		Documents map[string]json.RawMessage
		Window    struct{ LowerMs, UpperMs int64 }
	}
	if err != nil || json.Unmarshal(raw, &f) != nil {
		t.Fatal("synthetic local trial fixtures")
	}
	trial, err := localtrial.DecodeTrial(f.Documents["trial"])
	if err != nil {
		t.Fatal("synthetic local trial document")
	}
	claims, err := localtrial.DecodePermitClaims(f.Documents["permit"])
	if err != nil {
		t.Fatal("synthetic local trial claims")
	}
	current := localtrial.CurrentBinding{TrialID: trial.TrialID, OwnDevice: trial.TargetDevice, KeyThumbprint: trial.KeyThumbprint,
		ServiceAuthority: trial.ServiceAuthority, AuthorizationBinding: trial.AuthorizationBinding,
		SecurityEpoch: trial.SecurityEpoch, RevocationFloor: trial.RevocationFloor,
		BaselinePolicyRevision: trial.BaselinePolicyRevision, BaselineEnvelopeHash: trial.BaselineEnvelopeHash,
		BaselineContentHash: trial.BaselineContentHash, CandidateContentHash: trial.CandidateContentHash,
		ProposalHash: trial.ProposalHash, TrialAuthorityNotBeforeMs: trial.CreatedAtMs - 1000,
		TrialAuthorityUntilMs: trial.CreatedAtMs + 300000, BaselineNotBeforeMs: trial.CreatedAtMs - 1000,
		BaselineOfflineUntilMs: trial.CreatedAtMs + 300000, BaselineAuthorityUntilMs: trial.CreatedAtMs + 300000}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal("synthetic local trial root")
	}
	return trial, claims, current, localtrial.Window{LowerMs: f.Window.LowerMs, UpperMs: f.Window.UpperMs}, key
}

func localTrialToken(t *testing.T, claims any, kid, purpose string, key *ecdsa.PrivateKey) string {
	t.Helper()
	raw, _ := json.Marshal(claims)
	canonical, err := Canonical(raw)
	if err != nil {
		t.Fatal("synthetic local trial canonical claims")
	}
	compact, err := signDocument(canonical, kid, purpose, key)
	if err != nil {
		t.Fatal("synthetic local trial signature")
	}
	return compact
}

func TestLocalTrialSignedPurposeBindsExactOwnDeviceAndSnapshot(t *testing.T) {
	trial, claims, current, clock, key := localTrialFixture(t)
	kid := "synthetic-trial-root"
	roots := map[string]*ecdsa.PublicKey{kid: &key.PublicKey}
	compact := localTrialToken(t, claims, kid, localtrial.PermitType, key)
	verified, err := VerifyLocalTrialPermit(compact, trial, current, clock, roots)
	if err != nil || verified != claims {
		t.Fatal("exact signed local trial rejected")
	}
	for _, change := range []func(*localtrial.CurrentBinding){
		func(c *localtrial.CurrentBinding) { c.OwnDevice = "syntheticForeign01" },
		func(c *localtrial.CurrentBinding) { c.KeyThumbprint = identity.Hash([]byte("synthetic-other-own-key")) },
		func(c *localtrial.CurrentBinding) {
			c.ServiceAuthority = identity.Hash([]byte("synthetic-other-service"))
		},
		func(c *localtrial.CurrentBinding) {
			c.AuthorizationBinding = identity.Hash([]byte("synthetic-other-authority"))
		},
		func(c *localtrial.CurrentBinding) { c.SecurityEpoch++ },
		func(c *localtrial.CurrentBinding) { c.RevocationFloor++ },
		func(c *localtrial.CurrentBinding) { c.BaselinePolicyRevision++ },
	} {
		foreign := current
		change(&foreign)
		if _, err := VerifyLocalTrialPermit(compact, trial, foreign, clock, roots); err != localtrial.ErrInvalid {
			t.Fatal("foreign signed local trial accepted")
		}
	}
	changed := trial
	changed.ProposalHash = identity.Hash([]byte("synthetic-later-proposal"))
	if _, err := VerifyLocalTrialPermit(compact, changed, current, clock, roots); err != localtrial.ErrInvalid {
		t.Fatal("different immutable local trial accepted")
	}
}

func TestLocalTrialRejectsOrdinaryPreviewAndOtherPermitPurposes(t *testing.T) {
	trial, claims, current, clock, key := localTrialFixture(t)
	kid := "synthetic-trial-root"
	roots := map[string]*ecdsa.PublicKey{kid: &key.PublicKey}
	for _, purpose := range []string{"syn443-policy+jws", "syn443-configuration-preview+jws", "syn443-support-status+jws", "syn443-support-reconnect+jws", "syn443-local-trial-approval+jws"} {
		compact := localTrialToken(t, claims, kid, purpose, key)
		if _, err := VerifyLocalTrialPermit(compact, trial, current, clock, roots); err != localtrial.ErrInvalid {
			t.Fatal("another signed purpose became local trial")
		}
	}
	for _, change := range []func(*localtrial.PermitClaims){
		func(p *localtrial.PermitClaims) { p.Audience = "syn443-device" },
		func(p *localtrial.PermitClaims) { p.Scope = "configure" },
		func(p *localtrial.PermitClaims) { p.Trial.Action = "publish" },
		func(p *localtrial.PermitClaims) { p.Trial.Completion = "keep" },
	} {
		bad := claims
		change(&bad)
		if _, err := VerifyLocalTrialPermit(localTrialToken(t, bad, kid, localtrial.PermitType, key), trial, current, clock, roots); err != localtrial.ErrInvalid {
			t.Fatal("unsupported signed local trial action accepted")
		}
	}
	compact := localTrialToken(t, claims, kid, localtrial.PermitType, key)
	if _, err := Verify(compact, roots, trial.TargetDevice, time.UnixMilli(clock.UpperMs)); err == nil {
		t.Fatal("local trial became ordinary publication")
	}
	raw, ordinary, now := sample(t)
	ordinaryCompact, err := Sign(raw, kid, key, ordinary.TargetDevice, ordinary.Revision, now)
	if err != nil {
		t.Fatal("synthetic ordinary publication")
	}
	if _, err := Verify(ordinaryCompact, roots, ordinary.TargetDevice, now); err != nil {
		t.Fatal("ordinary verification changed")
	}
	if _, err := VerifyLocalTrialPermit(ordinaryCompact, trial, current, clock, roots); err != localtrial.ErrInvalid {
		t.Fatal("ordinary publication became local trial")
	}
}

func TestLocalTrialRejectsMalformedOrForeignRootsAndCompacts(t *testing.T) {
	trial, claims, current, clock, key := localTrialFixture(t)
	kid := "synthetic-trial-root"
	compact := localTrialToken(t, claims, kid, localtrial.PermitType, key)
	foreign, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal("synthetic foreign root")
	}
	tooMany := map[string]*ecdsa.PublicKey{kid: &key.PublicKey}
	for i := 0; i < 8; i++ {
		tooMany[strings.Repeat("r", i+1)] = &key.PublicKey
	}
	for _, roots := range []map[string]*ecdsa.PublicKey{nil, {}, tooMany,
		{kid: nil}, {kid: &foreign.PublicKey}, {"synthetic-orphan-root": &key.PublicKey},
		{kid: &key.PublicKey, "bad/root": &key.PublicKey},
		{kid: &key.PublicKey, "synthetic-invalid-point": {Curve: elliptic.P256(), X: big.NewInt(0), Y: big.NewInt(0)}},
		{kid: &key.PublicKey, "synthetic-nil-coordinate": {Curve: elliptic.P256(), X: nil, Y: big.NewInt(1)}},
		{kid: &key.PublicKey, "synthetic-other-curve": {Curve: elliptic.P384(), X: big.NewInt(1), Y: big.NewInt(1)}},
	} {
		if _, err := VerifyLocalTrialPermit(compact, trial, current, clock, roots); err != localtrial.ErrInvalid {
			t.Fatal("malformed or foreign local trial root accepted")
		}
	}
	delete(tooMany, "rrrrrrrr")
	if len(tooMany) != 8 {
		t.Fatal("synthetic exact root bound")
	}
	if _, err := VerifyLocalTrialPermit(compact, trial, current, clock, tooMany); err != nil {
		t.Fatal("exact local trial root bound rejected")
	}
	roots := map[string]*ecdsa.PublicKey{kid: &key.PublicKey}
	for _, raw := range []string{"", "x", compact + ".extra", compact + "=", strings.Repeat("x", localtrial.MaxSignedBytes+1), " " + compact} {
		if _, err := VerifyLocalTrialPermit(raw, trial, current, clock, roots); err != localtrial.ErrInvalid {
			t.Fatal("malformed local trial compact accepted")
		}
	}
}

func TestLocalTrialSignatureAndBothTrustedBoundsCannotBeSubstituted(t *testing.T) {
	trial, claims, current, clock, key := localTrialFixture(t)
	kid := "synthetic-trial-root"
	roots := map[string]*ecdsa.PublicKey{kid: &key.PublicKey}
	compact := localTrialToken(t, claims, kid, localtrial.PermitType, key)
	parts := strings.Split(compact, ".")
	signature, _ := base64.RawURLEncoding.DecodeString(parts[2])
	clear(signature[:32])
	parts[2] = base64.RawURLEncoding.EncodeToString(signature)
	if _, err := VerifyLocalTrialPermit(strings.Join(parts, "."), trial, current, clock, roots); err != localtrial.ErrInvalid {
		t.Fatal("changed local trial signature accepted")
	}
	pretty, _ := json.MarshalIndent(claims, "", " ")
	noncanonical, err := signDocument(pretty, kid, localtrial.PermitType, key)
	if err != nil {
		t.Fatal("synthetic noncanonical signature")
	}
	if _, err := VerifyLocalTrialPermit(noncanonical, trial, current, clock, roots); err != localtrial.ErrInvalid {
		t.Fatal("noncanonical signed local trial accepted")
	}
	for _, bad := range []localtrial.Window{{LowerMs: claims.IssuedAtMs - 1, UpperMs: clock.UpperMs},
		{LowerMs: clock.LowerMs, UpperMs: trial.TrialUntilMs},
		{LowerMs: trial.TrialUntilMs, UpperMs: trial.TrialUntilMs},
		{LowerMs: clock.UpperMs, UpperMs: clock.LowerMs}} {
		if _, err := VerifyLocalTrialPermit(compact, trial, current, bad, roots); err != localtrial.ErrInvalid {
			t.Fatal("expired or partly untrusted signed local trial accepted")
		}
	}
	current.BaselineOfflineUntilMs = trial.RestoreUntilMs
	if _, err := VerifyLocalTrialPermit(compact, trial, current, clock, roots); err != localtrial.ErrInvalid {
		t.Fatal("signed local trial lacked restoration headroom")
	}
	current.BaselineOfflineUntilMs = trial.RestoreUntilMs + 1
	current.TrialAuthorityUntilMs = trial.TrialUntilMs
	if _, err := VerifyLocalTrialPermit(compact, trial, current, clock, roots); err != localtrial.ErrInvalid {
		t.Fatal("signed local trial outlived original authority")
	}
}
