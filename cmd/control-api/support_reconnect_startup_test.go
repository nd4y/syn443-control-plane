package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/nd4y/syn443-control-plane/internal/deviceprovisioning"
	"github.com/nd4y/syn443-control-plane/internal/identity"
)

func TestControlReconnectStartupRequiresExplicitValidEpochAndConfiguredService(t *testing.T) {
	ctx := t.Context()
	head, err := loadControlSupportStatusEpoch(ctx, "", "")
	if err != nil || head != nil || installControlSupportReconnect(ctx, nil, head) != nil {
		t.Fatal("absent reconnect path attempted to enable the API")
	}
	path := filepath.Join(t.TempDir(), "epoch")
	if err := os.WriteFile(path, []byte("7\n"), 0600); err != nil {
		t.Fatal("synthetic epoch file unavailable", err)
	}
	for _, choice := range []struct{ configuration, head string }{{"", path}, {"configured", "relative-epoch"}, {"configured", path + ".missing"}} {
		if head, err := loadControlSupportStatusEpoch(ctx, choice.configuration, choice.head); head != nil || !errors.Is(err, identity.ErrInvalid) {
			t.Fatal("reconnect startup accepted an invalid trusted source", err)
		}
	}
	head, err = loadControlSupportStatusEpoch(ctx, "configured", path)
	if err != nil || head == nil {
		t.Fatal("could not read synthetic owned epoch", err)
	}
	control := &deviceprovisioning.ConfigurationControl{}
	if err := installControlSupportReconnect(ctx, control, head); !errors.Is(err, identity.ErrInvalid) || control.SupportReconnect != nil {
		t.Fatal("unconfigured service installed a reconnect backend", err)
	}
}
