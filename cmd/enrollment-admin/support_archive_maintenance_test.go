package main

import (
	"errors"
	"strconv"
	"testing"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/supportarchive"
)

func TestSupportArchiveOwnerCLIRequiresExplicitBatch(t *testing.T) {
	for _, want := range []int{1, 32, supportarchive.MaxArchivePurgeBatch} {
		if got, err := supportArchiveBatch([]string{"--batch", strconv.Itoa(want)}); err != nil || got != want {
			t.Fatal("valid bounded batch was lost", err)
		}
	}
	t.Setenv("SYN443_ENROLLMENT_CONFIG", "")
	for _, invalid := range [][]string{
		{"support-archive-maintain"}, {"support-archive-maintain", "--batch"},
		{"support-archive-maintain", "--batch", "0"}, {"support-archive-maintain", "--batch", "65"},
		{"support-archive-maintain", "--batch", "01"}, {"support-archive-maintain", "--batch", "+1"},
		{"support-archive-maintain", "--batch", "1e0"}, {"support-archive-maintain", "--batch", "1 "},
		{"support-archive-maintain", "--batch", "1", "--before", "now"},
		{"support-archive-migrate", "--batch", "1"},
	} {
		if err := runArguments(invalid, nil, nil); !errors.Is(err, identity.ErrInvalid) {
			t.Fatal("unexpected arguments reached configuration or owner SQL", err)
		}
	}
}
