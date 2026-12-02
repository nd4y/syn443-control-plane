package localtrial

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
)

func TestLocalTrialAdmissionMaintenanceRejectsUnsafeBoundsBeforeDatabase(t *testing.T) {
	now := time.UnixMilli(2000000000000)
	for _, tc := range []struct {
		at        time.Time
		retention time.Duration
		batch     int
	}{
		{time.Time{}, MinAdmissionRetention, 1},
		{time.UnixMilli(MaxInteger).Add(time.Millisecond), MinAdmissionRetention, 1},
		{now.Add(time.Nanosecond), MinAdmissionRetention, 1},
		{now, MinAdmissionRetention - time.Millisecond, 1},
		{now, MaxAdmissionRetention + time.Millisecond, 1},
		{now, MinAdmissionRetention + time.Nanosecond, 1},
		{now, MinAdmissionRetention, 0}, {now, MinAdmissionRetention, 65},
	} {
		if _, err := MaintainAdmissions(context.Background(), nil, tc.at, tc.retention, tc.batch); !errors.Is(err, ErrInvalid) {
			t.Fatal("invalid maintenance bound reached database", err)
		}
	}
	for _, at := range []time.Time{time.UnixMilli(1), now, time.UnixMilli(MaxInteger)} {
		if _, err := MaintainAdmissions(nil, nil, at, MinAdmissionRetention, 1); !errors.Is(err, ErrMaintenanceDenied) {
			t.Fatal("valid bounds require explicit owner database", err)
		}
	}
	for _, batch := range []int{-1, 0, 65} {
		if _, err := PurgeExpiredAdmissionProofs(context.Background(), nil, batch); !errors.Is(err, ErrInvalid) {
			t.Fatal("invalid proof purge bound reached the database", err)
		}
	}
	for _, batch := range []int{1, 64} {
		if _, err := PurgeExpiredAdmissionProofs(nil, nil, batch); !errors.Is(err, ErrMaintenanceDenied) {
			t.Fatal("valid bounds require explicit owner database", err)
		}
	}
}

func TestLocalTrialAdmissionCompactionLineageCannotSwapOriginalIdentity(t *testing.T) {
	id, parent, body, intent := identity.Hash([]byte("synthetic id")), identity.Hash([]byte("synthetic parent")), identity.Hash([]byte("synthetic body")), identity.Hash([]byte("synthetic intent"))
	first := admissionCompactionHash("witness", id, parent, body, intent, 2000000000000, 1)
	if !digest(first) || first != admissionCompactionHash("witness", id, parent, body, intent, 2000000000000, 1) {
		t.Fatal("stable bounded first lineage")
	}
	for _, changed := range []string{
		admissionCompactionHash("admission", id, parent, body, intent, 2000000000000, 1),
		admissionCompactionHash("witness", parent, id, body, intent, 2000000000000, 1),
		admissionCompactionHash("witness", id, parent, intent, body, 2000000000000, 1),
		admissionCompactionHash("witness", id, parent, body, intent, 2000000000001, 1),
		admissionCompactionHash("witness", id, parent, body, intent, 2000000000000, 2),
	} {
		if changed == first {
			t.Fatal("first identity/deadline/audit was interchangeable")
		}
	}
}
