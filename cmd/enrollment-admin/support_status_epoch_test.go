package main

import (
	"errors"
	"testing"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
)

func TestSupportStatusEpochCLIRequiresExactExpectation(t *testing.T) {
	for text, want := range map[string]int64{"0": 0, "7": 7, "9007199254740991": supportstatus.MaxInteger} {
		got, err := expectedSupportStatusEpoch([]string{"--expected", text})
		if err != nil || got != want {
			t.Fatal("exact expected epoch was not preserved", err)
		}
	}
	t.Setenv("SYN443_SUPPORT_STATUS_EPOCH_FILE", "")
	for _, args := range [][]string{
		nil,
		{"--expected", "01"},
		{"--expected", "+1"},
		{"--expected", "-1"},
		{"--expected", "9007199254740992"},
		{"--expected", "1.0"},
		{"--expected", "1", "--expected", "2"},
	} {
		if err := runArguments(append([]string{"support-status-align-epoch"}, args...), nil, nil); !errors.Is(err, identity.ErrInvalid) {
			t.Fatal("invalid owner arguments reached database configuration", err)
		}
	}
	if err := runArguments([]string{"support-status-align-epoch", "--expected", "0"}, nil, nil); !errors.Is(err, identity.ErrInvalid) {
		t.Fatal("missing explicit external epoch source was accepted", err)
	}
}
