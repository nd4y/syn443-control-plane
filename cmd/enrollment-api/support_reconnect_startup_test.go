package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
)

func TestEnrollmentSupportReconnectStartupRequiresExplicitValidEpochAndStore(t *testing.T) {
	ctx := t.Context()
	head, err := loadEnrollmentSupportStatusEpoch(ctx, "")
	if err != nil || head != nil || installEnrollmentSupportReconnect(ctx, nil, head) != nil {
		t.Fatal("default startup requires reconnect dependencies")
	}
	path := filepath.Join(t.TempDir(), "reconnect-epoch")
	if head, err := loadEnrollmentSupportStatusEpoch(ctx, path); head != nil || !errors.Is(err, identity.ErrInvalid) {
		t.Fatal("explicit path did not fail closed when unavailable")
	}
	if err := os.WriteFile(path, []byte("7\n"), 0600); err != nil {
		t.Fatal("write the synthetic owner epoch", err)
	}
	head, err = loadEnrollmentSupportStatusEpoch(ctx, path)
	if err != nil || head == nil {
		t.Fatal("valid external epoch was rejected")
	}
	if err := installEnrollmentSupportReconnect(ctx, &enrollment.API{}, head); !errors.Is(err, identity.ErrInvalid) {
		t.Fatal("missing restricted session store and roots were accepted")
	}
	stopped, cancel := context.WithCancel(ctx)
	cancel()
	if err := installEnrollmentSupportReconnect(stopped, nil, head); !errors.Is(err, identity.ErrInvalid) {
		t.Fatal("cancelled startup installed the backend")
	}
}
