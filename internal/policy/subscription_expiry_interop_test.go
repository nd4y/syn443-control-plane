package policy

import (
	"crypto/ecdsa"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

type subscriptionExpiryInteropSpecimen struct {
	SchemaVersion      int    `json:"schemaVersion"`
	Bundle             string `json:"bundle"`
	SubscriptionExpiry string `json:"subscriptionExpiry"`
	PolicyPublic       string `json:"policyPublic"`
	Kid                string `json:"kid"`
	TargetDevice       string `json:"targetDevice"`
	KeyThumbprint      string `json:"keyThumbprint"`
	NowMs              int64  `json:"nowMs"`
	ExpiresAtMs        int64  `json:"expiresAtMs"`
}

func TestSubscriptionExpiryGoInteropSpecimen(t *testing.T) {
	p, now, key, bundle := subscriptionExpiryFixture(t)
	roots := map[string]*ecdsa.PublicKey{subscriptionExpiryTestKID: &key.PublicKey}
	receipt, err := IssueSubscriptionExpiry(bundle, p, p.OfflineUntilMs, subscriptionExpiryTestKID, key)
	if err != nil || VerifySubscriptionExpiry(receipt, bundle, p, roots, now) != nil {
		t.Fatal("invalid synthetic subscription expiry")
	}
	specimen := subscriptionExpiryInteropSpecimen{
		SchemaVersion: 1, Bundle: bundle, SubscriptionExpiry: receipt,
		PolicyPublic: trialInteropPublic(t, &key.PublicKey), Kid: subscriptionExpiryTestKID,
		TargetDevice: p.TargetDevice, KeyThumbprint: p.KeyThumbprint,
		NowMs: now.UnixMilli(), ExpiresAtMs: p.OfflineUntilMs,
	}
	raw, err := json.Marshal(specimen)
	if err != nil || len(raw) == 0 || len(raw) > 8192 {
		t.Fatal("invalid subscription expiry interop specimen")
	}
	// The ordinary policy suite exercises the same signing path without export.
	if output, requested := os.LookupEnv("SYN443_SUBSCRIPTION_EXPIRY_INTEROP_OUTPUT"); requested {
		writeSubscriptionExpiryInterop(t, output, raw)
	}
}

func writeSubscriptionExpiryInterop(t *testing.T, output string, raw []byte) {
	t.Helper()
	owned, runner := os.Getenv("SYN443_OPERATION_OWNED"), os.Getenv("RUNNER_TEMP")
	if os.Getenv("GITHUB_ACTIONS") != "true" || !filepath.IsAbs(runner) || filepath.Clean(runner) != runner ||
		filepath.Dir(runner) == runner || filepath.Clean(owned) != owned || filepath.Dir(owned) != runner ||
		!regexp.MustCompile(`^syn443-operation-wire\.[a-zA-Z0-9]{8}$`).MatchString(filepath.Base(owned)) ||
		output != filepath.Join(owned, "subscription-expiry.json") {
		t.Fatal("invalid hosted subscription expiry interop destination")
	}
	for _, dir := range []string{runner, owned} {
		info, err := os.Lstat(dir)
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || (dir == owned && info.Mode().Perm() != 0o700) {
			t.Fatal("invalid hosted subscription expiry interop directory")
		}
	}
	file, err := os.OpenFile(output, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		t.Fatal("could not exclusively create the subscription expiry interop specimen")
	}
	n, writeErr := file.Write(raw)
	closeErr := file.Close()
	if writeErr != nil || closeErr != nil || n != len(raw) {
		t.Fatal("could not write the hosted subscription expiry interop specimen")
	}
}
