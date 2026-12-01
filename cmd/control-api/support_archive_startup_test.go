package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/nd4y/syn443-control-plane/internal/deviceprovisioning"
	"github.com/nd4y/syn443-control-plane/internal/identity"
)

func TestControlArchiveStartupRequiresExplicitOwnedEpochAndRestrictedSQL(t *testing.T) {
	ctx := t.Context()
	control := &deviceprovisioning.ConfigurationControl{}
	head, err := loadControlSupportStatusEpoch(ctx, "", "")
	if err != nil || head != nil || installControlSupportArchive(ctx, control, head) != nil || control.SupportArchive != nil {
		t.Fatal("default startup attempted to activate archives")
	}
	path := filepath.Join(t.TempDir(), "epoch")
	if err := os.WriteFile(path, []byte("7\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if head, err := loadControlSupportStatusEpoch(ctx, "", path); head != nil || !errors.Is(err, identity.ErrInvalid) {
		t.Fatal("archive startup accepted an epoch without the configuration service")
	}
	head, err = loadControlSupportStatusEpoch(ctx, "configured", path)
	if err != nil || head == nil {
		t.Fatal("synthetic owned epoch was unavailable", err)
	}
	if err := installControlSupportArchive(ctx, control, head); !errors.Is(err, identity.ErrInvalid) || control.SupportArchive != nil {
		t.Fatal("archive startup accepted a service with no restricted store", err)
	}
}
