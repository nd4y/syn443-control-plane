package supportchat

import (
	"math"
	"testing"
)

func TestUploadLimitsValidateEveryBound(t *testing.T) {
	for _, good := range []UploadLimits{
		{1, 1, 1, 1, 1, 1},
		{64, 1 << 40, 1 << 40, 65536, 1 << 40, 168},
		{8, 100 << 20, 1 << 30, 512, 1 << 30, 24},
	} {
		if good.Validate() != nil {
			t.Fatal("valid limits rejected")
		}
	}
	for _, bad := range []UploadLimits{
		{0, 1, 1, 1, 1, 1}, {65, 1, 1, 1, 1, 1},
		{1, 0, 1, 1, 1, 1}, {1, 2, 1, 1, 1, 1}, {1, 1, 1<<40 + 1, 1, 1, 1},
		{1, 1, 1, 0, 1, 1}, {1, 1, 1, 65537, 1, 1},
		{1, 1, 1, 1, 0, 1}, {1, 1, 1, 1, 1<<40 + 1, 1},
		{1, 1, 1, 1, 1, 0}, {1, 1, 1, 1, 1, 169},
		{1, 1, 1, 1, 1, math.MaxInt64},
	} {
		if bad.Validate() != ErrInvalid {
			t.Fatal("invalid limit accepted")
		}
	}
	valid := UploadLimits{1, 1, 1, 1, 1, 1}
	for _, stale := range []int64{0, -1, math.MaxInt64} {
		if _, err := ConfigureUploadLimits(t.Context(), nil, stale, valid); err != ErrInvalid {
			t.Fatal("invalid revision accepted")
		}
	}
}
