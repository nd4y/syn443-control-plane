package deviceprovisioning

import (
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
)

func TestLocalTrialControlRequestMatchesTransactionClockPrecision(t *testing.T) {
	for _, offset := range []time.Duration{0, time.Nanosecond, 500 * time.Microsecond, time.Millisecond - time.Nanosecond} {
		anchor := time.UnixMilli(120001).Add(offset)
		for _, elapsed := range []time.Duration{0, time.Nanosecond, 500 * time.Microsecond, time.Millisecond - time.Nanosecond, time.Millisecond, 1500 * time.Microsecond, 15*time.Second - time.Nanosecond} {
			observed := anchor.Add(elapsed)
			got, err := localTrialRequestedAtMs(anchor, observed)
			want := int64(120001) + int64(elapsed/time.Millisecond)
			if err != nil || got != want || got > observed.UnixMilli() {
				t.Fatalf("offset %v elapsed %v: got (%d,%v), want %d", offset, elapsed, got, err, want)
			}
		}
		for _, elapsed := range []time.Duration{-time.Nanosecond, -time.Second, 15 * time.Second, 16 * time.Second} {
			want := enrollment.ErrDenied
			if elapsed > 0 {
				want = enrollment.ErrUnavailable
			}
			if got, err := localTrialRequestedAtMs(anchor, anchor.Add(elapsed)); err != want || got != 0 {
				t.Fatalf("invalid clock accepted at %v", elapsed)
			}
		}
	}
}
