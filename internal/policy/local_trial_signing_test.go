package policy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"math/big"
	"strings"
	"testing"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/localtrial"
)

func trialSigningFixture(t *testing.T) (localtrial.Trial, localtrial.ApprovalBinding, localtrial.Window, *ecdsa.PrivateKey, *ecdsa.PrivateKey) {
	trial, _, c, w, config := localTrialFixture(t)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return trial, localtrial.ApprovalBinding{AdmissionHash: identity.Hash([]byte("trial admission")), ArtifactHash: identity.Hash([]byte("CONFIG retained artifact")), UntilMs: trial.TrialUntilMs, Current: c}, w, config, key
}
func TestLocalTrialSeparateConfigApprovalIssuesExistingDevicePermit(t *testing.T) {
	trial, b, w, c, p := trialSigningFixture(t)
	cr := map[string]*ecdsa.PublicKey{"config": &c.PublicKey}
	pr := map[string]*ecdsa.PublicKey{"policy": &p.PublicKey}
	approval, err := IssueLocalTrialApproval(trial, b, "config", c, w)
	if err != nil {
		t.Fatal(err)
	}
	permit, err := IssueLocalTrialPermit(trial, approval, b, w, cr, "policy", p)
	if err != nil {
		t.Fatal(err)
	}
	got, err := VerifyLocalTrialIssuance(permit, approval, trial, b, w, cr, pr)
	if err != nil || got.Claims.Trial != trial || got.ApprovalHash != identity.Hash([]byte(approval)) || got.PermitHash != identity.Hash([]byte(permit)) {
		t.Fatal("original proof chain")
	}
	if _, err = VerifyLocalTrialPermit(permit, trial, b.Current, w, pr); err != nil {
		t.Fatal("existing Android wire changed")
	}
	raw, _ := json.Marshal(got.Claims)
	if len(raw) <= 1024 || len(raw) > localtrial.MaxDocumentBytes {
		t.Fatal("shared trial fixture no longer exercises its distinct document cap")
	}
}
func TestLocalTrialIssuerRejectsUnsignedHashAndAllForeignPurposes(t *testing.T) {
	trial, b, w, c, p := trialSigningFixture(t)
	cr := map[string]*ecdsa.PublicKey{"config": &c.PublicKey}
	approval, err := IssueLocalTrialApproval(trial, b, "config", c, w)
	if err != nil {
		t.Fatal(err)
	}
	a, err := VerifyLocalTrialApproval(approval, trial, b, w, cr)
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"syn443-policy+jws", "syn443-configuration-preview+jws", localtrial.PermitType, "syn443-support-archive-approval+jws"} {
		bad := localTrialToken(t, a, "config", kind, c)
		if _, err = IssueLocalTrialPermit(trial, bad, b, w, cr, "policy", p); err == nil {
			t.Fatal("foreign purpose")
		}
	}
	for _, bad := range []string{"", b.ArtifactHash, identity.Hash([]byte(approval)), "{}"} {
		if _, err = IssueLocalTrialPermit(trial, bad, b, w, cr, "policy", p); err == nil {
			t.Fatal("unsigned substitute")
		}
	}
}
func TestLocalTrialIssuerRejectsRootOverlapAndMalformedPrivateKeys(t *testing.T) {
	trial, b, w, c, p := trialSigningFixture(t)
	cr := map[string]*ecdsa.PublicKey{"config": &c.PublicKey}
	approval, err := IssueLocalTrialApproval(trial, b, "config", c, w)
	if err != nil {
		t.Fatal(err)
	}
	for _, args := range []struct {
		kid string
		key *ecdsa.PrivateKey
	}{{"config", p}, {"policy", c}, {"policy", nil}, {"policy", &ecdsa.PrivateKey{PublicKey: p.PublicKey, D: big.NewInt(0)}}, {"policy", &ecdsa.PrivateKey{PublicKey: p.PublicKey, D: new(big.Int).Add(p.D, big.NewInt(1))}}} {
		if _, err = IssueLocalTrialPermit(trial, approval, b, w, cr, args.kid, args.key); err == nil {
			t.Fatal("overlapping or invalid signer")
		}
	}
	for _, roots := range []map[string]*ecdsa.PublicKey{nil, {"config": nil}, {"config": {Curve: elliptic.P256(), X: big.NewInt(0), Y: big.NewInt(0)}}} {
		if _, err = VerifyLocalTrialApproval(approval, trial, b, w, roots); err == nil {
			t.Fatal("invalid root")
		}
	}
	many := map[string]*ecdsa.PublicKey{}
	for _, name := range []string{"a", "b", "c", "d", "e", "f", "g", "h", "i"} {
		many[name] = &c.PublicKey
	}
	if _, err = VerifyLocalTrialApproval(approval, trial, b, w, many); err == nil {
		t.Fatal("unbounded roots")
	}
	permit, _ := IssueLocalTrialPermit(trial, approval, b, w, cr, "policy", p)
	if _, err = VerifyLocalTrialIssuance(permit, approval, trial, b, w, cr, map[string]*ecdsa.PublicKey{"policy": &p.PublicKey, "config": &p.PublicKey}); err == nil {
		t.Fatal("trust set overlap")
	}
	for _, input := range []any{make(chan int), map[string]string{"tooLarge": strings.Repeat("a", localtrial.MaxDocumentBytes+1)}} {
		if _, err = signLocalTrialClaims(input, "config", localtrial.ApprovalType, c); err == nil {
			t.Fatal("unbounded or unencodable document")
		}
	}
	if _, err = signLocalTrialClaims(map[string]int{"v": 1}, "invalid kid", localtrial.ApprovalType, c); err == nil {
		t.Fatal("invalid signing key id")
	}
	if _, err = IssueLocalTrialApproval(trial, b, "config", nil, w); err == nil {
		t.Fatal("nil CONFIG signer")
	}
}
func TestLocalTrialIssuerRejectsChangedAuthorityAndExpiredFirstApproval(t *testing.T) {
	trial, b, w, c, p := trialSigningFixture(t)
	cr := map[string]*ecdsa.PublicKey{"config": &c.PublicKey}
	approval, err := IssueLocalTrialApproval(trial, b, "config", c, w)
	if err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*localtrial.ApprovalBinding){func(v *localtrial.ApprovalBinding) { v.AdmissionHash = identity.Hash([]byte("new grant incarnation")) }, func(v *localtrial.ApprovalBinding) { v.ArtifactHash = identity.Hash([]byte("new candidate")) }, func(v *localtrial.ApprovalBinding) { v.Current.AuthorizationBinding = identity.Hash([]byte("revoked")) }, func(v *localtrial.ApprovalBinding) { v.Current.BaselinePolicyRevision++ }, func(v *localtrial.ApprovalBinding) { v.Current.TrialAuthorityUntilMs = trial.TrialUntilMs }} {
		bad := b
		change(&bad)
		if _, err = IssueLocalTrialPermit(trial, approval, bad, w, cr, "policy", p); err == nil {
			t.Fatal("changed current authority")
		}
	}
	end := localtrial.Window{LowerMs: b.UntilMs, UpperMs: b.UntilMs}
	if _, err = IssueLocalTrialPermit(trial, approval, b, end, cr, "policy", p); err == nil {
		t.Fatal("deadline equality")
	}
	before := localtrial.Window{LowerMs: w.LowerMs - 1, UpperMs: w.UpperMs}
	if _, err = IssueLocalTrialPermit(trial, approval, b, before, cr, "policy", p); err == nil {
		t.Fatal("issued before approval")
	}
}

func TestLocalTrialSigningRejectsMalformedDocumentsAndEveryIncompleteChain(t *testing.T) {
	trial, b, w, c, p := trialSigningFixture(t)
	cr := map[string]*ecdsa.PublicKey{"config": &c.PublicKey}
	pr := map[string]*ecdsa.PublicKey{"policy": &p.PublicKey}
	approval, e := IssueLocalTrialApproval(trial, b, "config", c, w)
	if e != nil {
		t.Fatal(e)
	}
	badTrial := trial
	badTrial.SchemaVersion = 0
	if _, e = IssueLocalTrialApproval(badTrial, b, "config", c, w); e == nil {
		t.Fatal("invalid trial signed")
	}
	badBinding := b
	badBinding.UntilMs++
	if _, e = IssueLocalTrialApproval(trial, badBinding, "config", c, w); e == nil {
		t.Fatal("changed approval cutoff signed")
	}
	if _, e = IssueLocalTrialApproval(trial, b, "bad kid", c, w); e == nil {
		t.Fatal("invalid CONFIG key id signed")
	}
	if _, e = IssueLocalTrialPermit(trial, approval, b, w, nil, "policy", p); e == nil {
		t.Fatal("missing CONFIG roots")
	}
	if _, e = IssueLocalTrialPermit(trial, approval, b, w, cr, "bad kid", p); e == nil {
		t.Fatal("invalid POLICY key id signed")
	}
	a, e := VerifyLocalTrialApproval(approval, trial, b, w, cr)
	if e != nil {
		t.Fatal(e)
	}
	a.Audience = localtrial.PermitAudience
	if _, e = VerifyLocalTrialApproval(localTrialToken(t, a, "config", localtrial.ApprovalType, c), trial, b, w, cr); e == nil {
		t.Fatal("wrong signed audience")
	}
	if _, e = VerifyLocalTrialIssuance("bad", "bad", trial, b, w, cr, pr); e == nil {
		t.Fatal("missing approval accepted")
	}
	if _, e = VerifyLocalTrialIssuance("bad", approval, trial, b, w, cr, pr); e == nil {
		t.Fatal("missing POLICY signature accepted")
	}
	hash, _ := localtrial.TrialHash(trial)
	old := localtrial.PermitClaims{SchemaVersion: 1, Audience: localtrial.PermitAudience, Scope: localtrial.Action, TrialHash: hash, IssuedAtMs: trial.CreatedAtMs, Trial: trial}
	if _, e = VerifyLocalTrialIssuance(localTrialToken(t, old, "policy", localtrial.PermitType, p), approval, trial, b, w, cr, pr); e == nil {
		t.Fatal("POLICY issued before CONFIG")
	}
}
