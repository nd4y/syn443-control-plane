package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/telemetry"
)

func TestTelemetryComparisonRequiresTwoCanonicalOrderedHours(t *testing.T) {
	const first, next = "2024-02-29T23:00Z", "2024-03-01T00:00Z"
	t.Setenv("SYN443_TELEMETRY_READER_DSN_FILE", "")
	blocked := func(time.Time) error {
		t.Fatal("comparison dispatched as a single-hour action")
		return nil
	}
	for _, hours := range [][]string{
		nil, {first}, {first, next, first}, {next, first}, {next, next},
		{"2023-02-29T23:00Z", next}, {first, "2024-03-01T00:01Z"},
		{first, "2024-03-01T01:00+01:00"}, {first, next + " "},
	} {
		if err := runArguments(append([]string{"telemetry-compare"}, hours...), blocked, blocked); err != identity.ErrInvalid {
			t.Fatal("unexpected hours reached the database boundary")
		}
	}
	if err := runArguments([]string{"telemetry-compare", first, next}, blocked, blocked); err != telemetry.ErrUnavailable {
		t.Fatal("valid leap-day comparison did not require reader credentials")
	}
}

func TestTelemetryComparisonUsesOnlyDedicatedSummaryReader(t *testing.T) {
	clearTelemetryPruneEnvironment(t)
	input := strings.Replace(telemetryPruneSyntheticDSN, "syn443_telemetry_retention@", "syn443_telemetry_reader@", 1)
	path := filepath.Join(t.TempDir(), "reader.dsn")
	if err := os.WriteFile(path, []byte(input), 0600); err != nil {
		t.Fatal(err)
	}
	config, err := comparisonTelemetryDSN.read(t.Context(), func(key string) string {
		if key != "SYN443_TELEMETRY_READER_DSN_FILE" {
			t.Fatal("unexpected credential source")
		}
		return path
	})
	if err != nil || config == nil || config.User != "syn443_telemetry_reader" || config.TLSConfig == nil || config.TLSConfig.InsecureSkipVerify {
		t.Fatal("reader did not require verified TLS")
	}
	for _, dsn := range []string{telemetryPruneSyntheticDSN, strings.Replace(input, "verify-full", "prefer", 1)} {
		if config, err := comparisonTelemetryDSN.parse([]byte(dsn)); err != telemetry.ErrUnavailable || config != nil {
			t.Fatal("invalid remote reader role or TLS accepted")
		}
	}
}
