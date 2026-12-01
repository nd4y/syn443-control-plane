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

func TestEnrollmentSupportStatusStartupRemainsDisabledWithoutEpochPath(t *testing.T) {
	ctx := t.Context()
	head, err := loadEnrollmentSupportStatusEpoch(ctx, "")
	if err != nil || head != nil || installEnrollmentSupportStatus(ctx, nil, head) != nil {
		t.Fatal("absent status path required an API, store or roots")
	}
}

func TestEnrollmentSupportStatusStartupRejectsExplicitInvalidOrCancelledEpoch(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "initial-epoch")
	invalid := filepath.Join(dir, "invalid-epoch")
	for location, content := range map[string]string{path: "7\n", invalid: "0\n"} {
		if err := os.WriteFile(location, []byte(content), 0600); err != nil {
			t.Fatal("synthetic epoch file unavailable")
		}
	}
	ctx := t.Context()
	for _, bad := range []string{"relative-epoch", invalid, path + ".missing"} {
		if head, err := loadEnrollmentSupportStatusEpoch(ctx, bad); head != nil || !errors.Is(err, identity.ErrInvalid) {
			t.Fatal("startup accepted an unsafe or unreadable epoch")
		}
	}
	stopped, cancel := context.WithCancel(ctx)
	cancel()
	if head, err := loadEnrollmentSupportStatusEpoch(stopped, path); head != nil || !errors.Is(err, identity.ErrInvalid) {
		t.Fatal("cancelled startup loaded support status")
	}
	head, err := loadEnrollmentSupportStatusEpoch(ctx, path)
	if err != nil || head == nil {
		t.Fatal("valid owner epoch was not admitted")
	}
	next := filepath.Join(dir, "next-epoch")
	if err := os.WriteFile(next, []byte("8\n"), 0600); err != nil || os.Rename(next, path) != nil {
		t.Fatal("synthetic epoch rotation unavailable")
	}
	if epoch, err := head(ctx); err != nil || epoch != 8 {
		t.Fatal("startup froze the first external epoch")
	}
	if err := installEnrollmentSupportStatus(ctx, &enrollment.API{}, head); !errors.Is(err, identity.ErrInvalid) {
		t.Fatal("enrollment without its restricted store and roots installed status API")
	}
}
