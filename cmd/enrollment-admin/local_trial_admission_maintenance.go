package main

import (
	"context"
	"encoding/json"
	"os"
	"strconv"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/localtrial"
)

func localTrialAdmissionMaintenanceOptions(args []string) (time.Duration, int, error) {
	if len(args) != 4 || args[0] != "--retention-hours" || args[2] != "--batch" {
		return 0, 0, identity.ErrInvalid
	}
	hours, hourErr := strconv.Atoi(args[1])
	batch, batchErr := strconv.Atoi(args[3])
	if hourErr != nil || batchErr != nil || strconv.Itoa(hours) != args[1] || strconv.Itoa(batch) != args[3] ||
		hours < int(localtrial.MinAdmissionRetention/time.Hour) || hours > int(localtrial.MaxAdmissionRetention/time.Hour) ||
		batch < 1 || batch > localtrial.MaxAdmissionMaintenanceBatch {
		return 0, 0, identity.ErrInvalid
	}
	return time.Duration(hours) * time.Hour, batch, nil
}

func runLocalTrialAdmissionMaintenance(args []string) error {
	retention, batch, err := localTrialAdmissionMaintenanceOptions(args)
	if err != nil {
		return err
	}
	config, err := enrollment.ReadConfig(os.Getenv("SYN443_ENROLLMENT_CONFIG"))
	if err != nil {
		return err
	}
	store, err := enrollment.OpenStore(config)
	if err != nil {
		return err
	}
	defer store.DB.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var now time.Time
	if err := store.DB.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return enrollment.ErrUnavailable
	}
	summary, err := localtrial.MaintainAdmissions(ctx, store.DB, now.Truncate(time.Millisecond), retention, batch)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(summary)
}

func localTrialAdmissionProofPurgeOptions(args []string) (int, error) {
	if len(args) != 2 || args[0] != "--batch" {
		return 0, identity.ErrInvalid
	}
	batch, err := strconv.Atoi(args[1])
	if err != nil || strconv.Itoa(batch) != args[1] || batch < 1 || batch > localtrial.MaxAdmissionMaintenanceBatch {
		return 0, identity.ErrInvalid
	}
	return batch, nil
}

func runLocalTrialAdmissionProofPurge(args []string) error {
	batch, err := localTrialAdmissionProofPurgeOptions(args)
	if err != nil {
		return err
	}
	config, err := enrollment.ReadConfig(os.Getenv("SYN443_ENROLLMENT_CONFIG"))
	if err != nil {
		return err
	}
	store, err := enrollment.OpenStore(config)
	if err != nil {
		return err
	}
	defer store.DB.Close()
	count, err := localtrial.PurgeExpiredAdmissionProofs(context.Background(), store.DB, batch)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(struct {
		Proofs int64 `json:"proofs"`
	}{count})
}
