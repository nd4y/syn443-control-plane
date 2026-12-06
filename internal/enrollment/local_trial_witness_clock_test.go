package enrollment

import (
	"errors"
	"testing"
	"time"
)

func TestLocalTrialWitnessClockSharesTransactionAnchorPrecision(t *testing.T) {
	for _, tc := range []struct {
		name    string
		offset  time.Duration
		elapsed time.Duration
		want    int64
	}{
		{"aligned", 0, 4200 * time.Microsecond, 4},
		{"submillisecond-with-carry", 900 * time.Microsecond, 200 * time.Microsecond, 0},
		{"elapsed-with-carry", 900 * time.Microsecond, 4200 * time.Microsecond, 4},
		{"exact-elapsed-boundary", 999 * time.Microsecond, time.Millisecond, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			anchor := time.UnixMilli(1000).Add(tc.offset)
			got, err := witnessRequestedAtMs(anchor, anchor.Add(tc.elapsed))
			if err != nil || got != anchor.UnixMilli()+tc.want {
				t.Fatalf("transaction-relative timestamp = %d, error = %v", got, err)
			}
		})
	}
	anchor := time.UnixMilli(1000)
	if _, err := witnessRequestedAtMs(anchor, anchor.Add(-time.Microsecond)); !errors.Is(err, ErrDenied) {
		t.Fatal("an observation before the transaction anchor was accepted")
	}
}
