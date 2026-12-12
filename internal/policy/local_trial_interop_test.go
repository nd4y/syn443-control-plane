package policy

import (
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"testing"

	"github.com/nd4y/syn443-control-plane/internal/identity"
)

// Only synthetic compacts and their ephemeral public keys cross the boundary.
// The Android verifier obtains the reviewed trial and authority independently
// from its own locked contract corpus.
type trialInteropSpecimen struct {
	SchemaVersion int    `json:"schemaVersion"`
	Approval      string `json:"approval"`
	Permit        string `json:"permit"`
	PermitHash    string `json:"permitHash"`
	TrialHash     string `json:"trialHash"`
	ConfigPublic  string `json:"configPublic"`
	PolicyPublic  string `json:"policyPublic"`
}

func trialInteropPublic(t *testing.T, key *ecdsa.PublicKey) string {
	t.Helper()
	raw, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		t.Fatal("invalid synthetic trial verification key")
	}
	return base64.StdEncoding.EncodeToString(raw)
}

func TestLocalTrialGoInteropSpecimen(t *testing.T) {
	trial, binding, clock, config, policy := trialSigningFixture(t)
	configRoots := map[string]*ecdsa.PublicKey{"fixture-config": &config.PublicKey}
	policyRoots := map[string]*ecdsa.PublicKey{"fixture-policy": &policy.PublicKey}
	approval, err := IssueLocalTrialApproval(trial, binding, "fixture-config", config, clock)
	if err != nil {
		t.Fatal("synthetic CONFIG approval failed")
	}
	permit, err := IssueLocalTrialPermit(trial, approval, binding, clock, configRoots, "fixture-policy", policy)
	if err != nil {
		t.Fatal("synthetic POLICY issuance failed")
	}
	verified, err := VerifyLocalTrialIssuance(permit, approval, trial, binding, clock, configRoots, policyRoots)
	if err != nil || verified.Claims.Trial != trial || verified.Claims.IssuedAtMs != clock.LowerMs ||
		verified.PermitHash != identity.Hash([]byte(permit)) || verified.ApprovalHash != identity.Hash([]byte(approval)) {
		t.Fatal("synthetic trial issuance mismatch")
	}
	if _, err := VerifyLocalTrialPermit(approval, trial, binding.Current, clock, configRoots); err == nil {
		t.Fatal("CONFIG approval accepted as a trial permit")
	}
	late := clock
	late.UpperMs = trial.TrialUntilMs
	if _, err := VerifyLocalTrialPermit(permit, trial, binding.Current, late, policyRoots); err == nil {
		t.Fatal("expired trial accepted during the restore reserve")
	}
	specimen := trialInteropSpecimen{
		SchemaVersion: 1, Approval: approval, Permit: permit, PermitHash: verified.PermitHash,
		TrialHash: verified.Claims.TrialHash, ConfigPublic: trialInteropPublic(t, &config.PublicKey),
		PolicyPublic: trialInteropPublic(t, &policy.PublicKey),
	}
	raw, err := json.Marshal(specimen)
	if err != nil || len(raw) == 0 || len(raw) > 8192 || specimen.ConfigPublic == specimen.PolicyPublic {
		t.Fatal("invalid synthetic trial specimen")
	}

	// Ordinary test runs exercise the complete signing chain without exporting.
	if output, requested := os.LookupEnv("SYN443_LOCAL_TRIAL_INTEROP_OUTPUT"); requested {
		writeTrialInteropSpecimen(t, output, raw)
	}
}

func writeTrialInteropSpecimen(t *testing.T, output string, raw []byte) {
	t.Helper()
	owned, runner := os.Getenv("SYN443_OPERATION_OWNED"), os.Getenv("RUNNER_TEMP")
	if os.Getenv("GITHUB_ACTIONS") != "true" || !filepath.IsAbs(runner) || filepath.Clean(runner) != runner ||
		filepath.Dir(runner) == runner || filepath.Clean(owned) != owned || filepath.Dir(owned) != runner ||
		!regexp.MustCompile(`^syn443-operation-wire\.[a-zA-Z0-9]{8}$`).MatchString(filepath.Base(owned)) ||
		output != filepath.Join(owned, "local-trial.json") {
		t.Fatal("invalid hosted trial interop destination")
	}
	for _, dir := range []string{runner, owned} {
		info, err := os.Lstat(dir)
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || (dir == owned && info.Mode().Perm() != 0o700) {
			t.Fatal("invalid hosted trial interop directory")
		}
	}
	file, err := os.OpenFile(output, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		t.Fatal("could not exclusively create the trial interop specimen")
	}
	n, writeErr := file.Write(raw)
	closeErr := file.Close()
	if writeErr != nil || closeErr != nil || n != len(raw) {
		t.Fatal("could not write the hosted trial interop specimen")
	}
}
