package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
)

func TestArchivePolicyStartupRequiresAnExternalConfigurationSigner(t *testing.T) {
	ctx := t.Context()
	head, err := readSupportArchivePolicyStartup(ctx, "", nil)
	issuer, installErr := installSupportArchivePolicy(ctx, head, nil, nil, enrollment.Config{})
	if err != nil || head != nil || issuer != nil || installErr != nil {
		t.Fatal("default startup issued archive permits")
	}
	path := filepath.Join(t.TempDir(), "epoch")
	if err := os.WriteFile(path, []byte("7\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, config := range []*configurationStartup{nil, {}} {
		if head, err := readSupportArchivePolicyStartup(ctx, path, config); head != nil || !errors.Is(err, identity.ErrInvalid) {
			t.Fatal("archive startup accepted a non-external configuration signer")
		}
	}
	config := &configurationStartup{mode: configurationQueueExternal}
	head, err = readSupportArchivePolicyStartup(ctx, path, config)
	if err != nil || head == nil {
		t.Fatal("synthetic epoch was unavailable", err)
	}
	if issuer, err := installSupportArchivePolicy(ctx, head, nil, config, enrollment.Config{}); issuer != nil || !errors.Is(err, identity.ErrInvalid) {
		t.Fatal("archive startup accepted a missing policy publisher")
	}
}
