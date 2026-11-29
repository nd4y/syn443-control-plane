package main

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
)

type restoredDeviceBinding struct {
	DeviceID      string `json:"deviceId"`
	Owner         string `json:"owner"`
	KeyThumbprint string `json:"keyThumbprint"`
}

type restoredDeviceRevocation string

const (
	restoredDeviceRevoked  restoredDeviceRevocation = "revoked"
	restoredAlreadyRevoked restoredDeviceRevocation = "already_revoked"
	restoredDeviceMissing  restoredDeviceRevocation = "not_found"
	restoredDeviceMismatch restoredDeviceRevocation = "binding_mismatch"
)

func runRestoredDeviceRevocation(database string) error {
	if !validRestoreDatabase(database) {
		return identity.ErrInvalid
	}
	raw, err := enrollment.PrivateFile(os.Getenv("SYN443_RESTORE_DEVICE_WITHDRAWAL"), 1024)
	if err != nil {
		return err
	}
	var expected restoredDeviceBinding
	if identity.DecodeOperatorDocument(raw, &expected) != nil {
		return identity.ErrInvalid
	}
	for _, value := range []string{expected.DeviceID, expected.Owner, expected.KeyThumbprint} {
		decoded, err := base64.RawURLEncoding.Strict().DecodeString(value)
		if err != nil || len(decoded) != sha256.Size || base64.RawURLEncoding.EncodeToString(decoded) != value {
			return identity.ErrInvalid
		}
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
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	outcome, err := revokeRestoredDevice(ctx, store.DB, database, expected)
	if err != nil {
		return err
	}
	if err := json.NewEncoder(os.Stdout).Encode(struct {
		Outcome restoredDeviceRevocation `json:"outcome"`
	}{outcome}); err != nil {
		return err
	}
	if outcome == restoredDeviceMissing || outcome == restoredDeviceMismatch {
		return identity.ErrInvalid
	}
	return nil
}

func revokeRestoredDevice(ctx context.Context, db *sql.DB, database string, expected restoredDeviceBinding) (restoredDeviceRevocation, error) {
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	if err := requireRestoreDatabaseOwner(ctx, tx, database, "identity_devices", "identity_sessions"); err != nil {
		return "", err
	}
	// Both enrollment and refresh hold this device lock before writing sessions.
	// They see the inactive binding even if they began before the withdrawal.
	var matches, active bool
	err = tx.QueryRowContext(ctx, `SELECT owner=$2 AND jkt=$3,active
		FROM public.identity_devices WHERE id=$1 FOR UPDATE`,
		expected.DeviceID, expected.Owner, expected.KeyThumbprint).Scan(&matches, &active)
	if errors.Is(err, sql.ErrNoRows) {
		return restoredDeviceMissing, nil
	}
	if err != nil {
		return "", err
	}
	if !matches {
		return restoredDeviceMismatch, nil
	}
	outcome := restoredAlreadyRevoked
	if active {
		if _, err := tx.ExecContext(ctx, `UPDATE public.identity_devices SET active=false WHERE id=$1`, expected.DeviceID); err != nil {
			return "", err
		}
		outcome = restoredDeviceRevoked
	}
	if _, err := tx.ExecContext(ctx, `UPDATE public.identity_sessions SET active=false WHERE device=$1 AND active`, expected.DeviceID); err != nil {
		return "", err
	}
	if err := tx.Commit(); err != nil {
		return "", err
	}
	return outcome, nil
}
