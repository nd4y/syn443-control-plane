package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/nd4y/syn443-control-plane/internal/deviceprovisioning"
	"github.com/nd4y/syn443-control-plane/internal/identity"
)

func TestControlSupportStatusStartupRemainsDisabledWithoutEpochPath(t *testing.T) {
	ctx := t.Context()
	head, err := loadControlSupportStatusEpoch(ctx, "", "")
	if err != nil || head != nil || installControlSupportStatus(ctx, nil, head) != nil {
		t.Fatal("absent status path required a configuration or status store")
	}
}

func TestControlSupportStatusStartupRequiresConfigurationAndValidEpoch(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "epoch")
	if err := os.WriteFile(path, []byte("7\n"), 0600); err != nil {
		t.Fatal("synthetic epoch file unavailable")
	}
	for _, input := range []struct{ cfg, epoch string }{
		{"", path},
		{"configured", "relative-epoch"},
		{"configured", path + ".missing"},
	} {
		head, err := loadControlSupportStatusEpoch(ctx, input.cfg, input.epoch)
		if head != nil || !errors.Is(err, identity.ErrInvalid) {
			t.Fatal("explicit option bypassed configuration or trusted epoch read")
		}
	}
	head, err := loadControlSupportStatusEpoch(ctx, "configured", path)
	if err != nil || head == nil {
		t.Fatal("valid owner epoch was not admitted")
	}
	if epoch, err := head(ctx); err != nil || epoch != 7 {
		t.Fatal("wrong trusted epoch")
	}
	control := &deviceprovisioning.ConfigurationControl{}
	if err := installControlSupportStatus(ctx, control, head); !errors.Is(err, identity.ErrInvalid) || control.SupportStatus != nil {
		t.Fatal("unconfigured control service installed status backend")
	}
}
