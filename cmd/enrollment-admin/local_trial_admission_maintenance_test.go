package main

import (
	"errors"
	"strconv"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
)

func TestLocalTrialAdmissionMaintenanceCLIRequiresExplicitBoundedArguments(t *testing.T) {
	for _, option := range []struct {
		hours, batch string
		retention    time.Duration
		limit        int
	}{
		{"24", "1", 24 * time.Hour, 1},
		{"168", "32", 168 * time.Hour, 32},
		{"720", "64", 720 * time.Hour, 64},
	} {
		retention, batch, err := localTrialAdmissionMaintenanceOptions([]string{"--retention-hours", option.hours, "--batch", option.batch})
		if err != nil || retention != option.retention || batch != option.limit {
			t.Fatal("explicit bounded arguments did not preserve the requested batch", err)
		}
	}
	t.Setenv("SYN443_ENROLLMENT_CONFIG", "")
	for _, args := range [][]string{
		nil,
		{"--batch", "1"},
		{"--retention-hours", "24"},
		{"--batch", "1", "--retention-hours", "24"},
		{"--retention-hours", "-24", "--batch", "1"},
		{"--retention-hours", "24", "--batch", "-1"},
		{"--retention-hours", "999999999999999999999999", "--batch", "1"},
		{"--retention-hours", "24", "--batch", "999999999999999999999999"},
		{"--retention-hours", "24 ", "--batch", "1"},
		{"--retention-hours", "24", "--batch", "01"},
		{"--retention-hours", "23", "--batch", "1"},
		{"--retention-hours", "721", "--batch", "1"},
		{"--retention-hours", "24", "--batch", "0"},
		{"--retention-hours", "24", "--batch", "65"},
		{"--retention-hours", "024", "--batch", "+1"},
		{"--retention-hours", "720.0", "--batch", "1"},
		{"--retention-hours", "24", "--batch", "64", "--batch", "65"},
	} {
		if err := runArguments(append([]string{"local-trial-admission-maintain"}, args...), nil, nil); !errors.Is(err, identity.ErrInvalid) {
			t.Fatal("invalid maintenance arguments reached the owner configuration", err)
		}
	}
	for _, batch := range []int{1, 64} {
		got, err := localTrialAdmissionProofPurgeOptions([]string{"--batch", strconv.Itoa(batch)})
		if err != nil || got != batch {
			t.Fatal("invalid proof purge bound", err)
		}
	}
	for _, args := range [][]string{
		nil, {"--batch"}, {"--batch", "0"}, {"--batch", "65"}, {"--batch", "01"},
		{"--batch", "+1"}, {"--batch", "-1"}, {"--batch", "1 "}, {"--batch", "1", "--batch", "1"},
		{"--batch", "1", "--retention-hours", "24"}, {"--limit", "1"},
	} {
		if err := runArguments(append([]string{"local-trial-admission-proof-purge"}, args...), nil, nil); !errors.Is(err, identity.ErrInvalid) {
			t.Fatal("invalid proof purge arguments reached the owner configuration", err)
		}
	}
}
