package policy

import (
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
)

type supportStatusInteropSpecimen struct {
	SchemaVersion int                   `json:"schemaVersion"`
	Command       supportstatus.Command `json:"command"`
	Approval      string                `json:"approval"`
	Permit        string                `json:"permit"`
	RequestHash   string                `json:"requestHash"`
	PermitHash    string                `json:"permitHash"`
	ConfigPublic  string                `json:"configPublic"`
	PolicyPublic  string                `json:"policyPublic"`
	NowMs         int64                 `json:"nowMs"`
	ExpiresAtMs   int64                 `json:"expiresAtMs"`
}

func statusInteropPublic(t *testing.T, key *ecdsa.PublicKey) string {
	t.Helper()
	raw, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		t.Fatal("invalid synthetic status verification key")
	}
	return base64.StdEncoding.EncodeToString(raw)
}

func TestSupportStatusGoInteropSpecimen(t *testing.T) {
	command, claims, now := supportStatusSigningFixture(t)
	command.SecurityEpoch, command.RevocationFloor = 4, 77
	configKey, policyKey := supportStatusSigningKey(t), supportStatusSigningKey(t)
	configRoots := map[string]*ecdsa.PublicKey{"fixture-config": &configKey.PublicKey}
	policyRoots := map[string]*ecdsa.PublicKey{"fixture-policy": &policyKey.PublicKey}
	approval, err := IssueSupportStatusApproval(command, claims.RequestedBy, "fixture-config",
		configKey, command.ExpiresAtMs, now.Add(-time.Second))
	if err != nil {
		t.Fatal("status interop approval failed")
	}
	expires := command.ExpiresAtMs - 15_000
	permit, err := IssueSupportStatusPermit(command, claims.RequestedBy, approval, configRoots,
		"fixture-policy", policyKey, expires, now)
	if err != nil {
		t.Fatal("status interop permit failed")
	}
	parsed, err := VerifySupportStatusPermit(permit, command, policyRoots, now)
	if err != nil || parsed.ExpiresAtMs != expires || parsed.IssuedAtMs != now.UnixMilli() {
		t.Fatal("status interop lease did not keep its exact bounds")
	}
	specimen := supportStatusInteropSpecimen{
		SchemaVersion: 1, Command: command, Approval: approval, Permit: permit,
		RequestHash: parsed.RequestHash, PermitHash: identity.Hash([]byte(permit)),
		ConfigPublic: statusInteropPublic(t, &configKey.PublicKey), PolicyPublic: statusInteropPublic(t, &policyKey.PublicKey),
		NowMs: now.UnixMilli(), ExpiresAtMs: expires,
	}
	raw, err := json.Marshal(specimen)
	if err != nil || len(raw) == 0 || len(raw) > 8192 || specimen.ConfigPublic == specimen.PolicyPublic {
		t.Fatal("status interop specimen is invalid")
	}
	if output := os.Getenv("SYN443_SUPPORT_STATUS_INTEROP_OUTPUT"); output != "" {
		writeStatusInteropSpecimen(t, output, raw)
	}
}

func writeStatusInteropSpecimen(t *testing.T, output string, raw []byte) {
	t.Helper()
	dir, runner := filepath.Dir(output), os.Getenv("RUNNER_TEMP")
	if os.Getenv("GITHUB_ACTIONS") != "true" || !filepath.IsAbs(output) || filepath.Clean(output) != output ||
		!filepath.IsAbs(runner) || filepath.Dir(dir) != filepath.Clean(runner) ||
		filepath.Base(output) != "support-status.json" || !strings.HasPrefix(filepath.Base(dir), "syn443-operation-wire.") {
		t.Fatal("invalid hosted status interop destination")
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		t.Fatal("invalid hosted status interop directory")
	}
	file, err := os.OpenFile(output, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		t.Fatal("could not create the new hosted status interop specimen")
	}
	n, writeErr := file.Write(raw)
	closeErr := file.Close()
	if writeErr != nil || closeErr != nil || n != len(raw) {
		t.Fatal("could not write the hosted status interop specimen")
	}
}
