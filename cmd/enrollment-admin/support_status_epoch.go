package main

import (
	"context"
	"encoding/json"
	"os"
	"strconv"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusauthority"
)

func expectedSupportStatusEpoch(args []string) (int64, error) {
	if len(args) != 2 || args[0] != "--expected" {
		return 0, identity.ErrInvalid
	}
	value, err := strconv.ParseInt(args[1], 10, 64)
	if err != nil || value < 0 || value > supportstatus.MaxInteger || strconv.FormatInt(value, 10) != args[1] {
		return 0, identity.ErrInvalid
	}
	return value, nil
}

func runSupportStatusEpochAlignment(args []string) error {
	expected, err := expectedSupportStatusEpoch(args)
	if err != nil {
		return err
	}
	head, err := supportstatusauthority.FileEpochHead(os.Getenv("SYN443_SUPPORT_STATUS_EPOCH_FILE"))
	if err != nil {
		return identity.ErrInvalid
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
	result, err := supportstatusauthority.AlignDatabaseEpoch(ctx, store.DB, head, expected)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(result)
}
