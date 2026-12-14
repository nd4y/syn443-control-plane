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

type restoredAccountBinding struct {
	Owner     string `json:"owner"`
	GrantHash string `json:"grantHash"`
}

func readRestoredAccountWithdrawal(path string) (restoredAccountBinding, error) {
	raw, err := enrollment.PrivateFile(path, 1024)
	if err != nil {
		return restoredAccountBinding{}, err
	}
	var target restoredAccountBinding
	if identity.DecodeOperatorDocument(raw, &target) != nil {
		return restoredAccountBinding{}, identity.ErrInvalid
	}
	for _, field := range []string{target.Owner, target.GrantHash} {
		b, err := base64.RawURLEncoding.Strict().DecodeString(field)
		if err != nil || len(b) != sha256.Size || base64.RawURLEncoding.EncodeToString(b) != field {
			return restoredAccountBinding{}, identity.ErrInvalid
		}
	}
	return target, nil
}

// The worker needs the database grant to be enabled. A subsequent owner
// "authorize" may enable it again, so reject even a replacement for this owner
// in the supplied grant source. Recovery still requires a deployment review.
func checkRestoredAccountGrants(path, owner string) error {
	raw, err := enrollment.PrivateFile(path, 524288)
	if err != nil {
		return err
	}
	var grants []enrollment.Grant
	if identity.DecodeOperatorDocument(raw, &grants) != nil || grants == nil || len(grants) > 128 {
		return identity.ErrInvalid
	}
	for _, g := range grants {
		if g.Issuer == "" || g.Subject == "" || enrollment.Owner(g.Issuer, g.Subject) == owner {
			return identity.ErrInvalid
		}
	}
	return nil
}

func runRestoredAccountRevocation(database string) error {
	if !validRestoreDatabase(database) {
		return identity.ErrInvalid
	}
	expected, err := readRestoredAccountWithdrawal(os.Getenv("SYN443_RESTORE_ACCOUNT_WITHDRAWAL"))
	if err != nil {
		return err
	}
	if path, ok := os.LookupEnv("SYN443_ENROLLMENT_GRANTS"); ok {
		if err := checkRestoredAccountGrants(path, expected.Owner); err != nil {
			return err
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
	outcome, err := revokeRestoredAccount(ctx, store.DB, database, expected)
	if err != nil {
		return err
	}
	if err := json.NewEncoder(os.Stdout).Encode(struct {
		Outcome string `json:"outcome"`
	}{outcome}); err != nil {
		return err
	}
	if outcome != "revoked" && outcome != "already_revoked" {
		return identity.ErrInvalid
	}
	return nil
}

func revokeRestoredAccount(ctx context.Context, db *sql.DB, database string, expected restoredAccountBinding) (string, error) {
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	if err := requireRestoreDatabaseOwner(ctx, tx, database, "identity_accounts", "identity_devices"); err != nil {
		return "", err
	}
	if err := requireRestoreDatabaseOwner(ctx, tx, database, "identity_devices", "identity_sessions"); err != nil {
		return "", err
	}

	// Enrollment, refresh and access take the same account lock before
	// authorizing or issuing a device session. A stale recovery record must
	// never retire a new grant or affect a web-only operator.
	var issuer, subject, hash string
	var enabled bool
	var limit int
	err = tx.QueryRowContext(ctx, `SELECT issuer,subject,grant_hash,enabled,device_limit
        FROM public.identity_accounts WHERE owner=$1 FOR UPDATE`, expected.Owner).
		Scan(&issuer, &subject, &hash, &enabled, &limit)
	if errors.Is(err, sql.ErrNoRows) {
		return "not_found", nil
	}
	if err != nil {
		return "", err
	}
	if limit < 1 || hash != expected.GrantHash || enrollment.Owner(issuer, subject) != expected.Owner {
		return "binding_mismatch", nil
	}
	outcome := "already_revoked"
	if enabled {
		result, err := tx.ExecContext(ctx, `UPDATE public.identity_accounts SET enabled=false
            WHERE owner=$1 AND grant_hash=$2 AND enabled`, expected.Owner, expected.GrantHash)
		if err != nil {
			return "", err
		}
		if n, err := result.RowsAffected(); err != nil || n != 1 {
			return "", identity.ErrInvalid
		}
		outcome = "revoked"
	}
	if _, err := tx.ExecContext(ctx, `UPDATE public.identity_sessions s SET active=false
        FROM public.identity_devices d WHERE s.device=d.id AND d.owner=$1 AND s.active`, expected.Owner); err != nil {
		return "", err
	}
	if err := tx.Commit(); err != nil {
		return "", err
	}
	return outcome, nil
}
