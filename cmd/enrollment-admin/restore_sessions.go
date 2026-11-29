package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"regexp"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
)

var recoveryOperationID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

func validRestoreDatabase(database string) bool {
	if len(database) == 0 || len(database) > 63 || !utf8.ValidString(database) {
		return false
	}
	for _, ch := range database {
		if unicode.IsControl(ch) {
			return false
		}
	}
	return true
}

func runRestoreSessionRetirement(database, operation string) error {
	if !validRestoreDatabase(database) || !recoveryOperationID.MatchString(operation) {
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
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	count, err := retireRestoredDeviceSessions(ctx, store.DB, database, operation)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(struct {
		Retired int64 `json:"retiredDeviceSessions"`
	}{count})
}

func retireRestoredDeviceSessions(ctx context.Context, db *sql.DB, database, operation string) (int64, error) {
	// A caller that lost the insert race must see the winner's receipt in
	// its following SELECT, even when the owner's default is repeatable read.
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	if err := requireRestoreDatabaseOwner(ctx, tx, database, "identity_sessions", "identity_restore_session_retirements"); err != nil {
		return 0, err
	}
	claim, err := tx.ExecContext(ctx, `INSERT INTO public.identity_restore_session_retirements(operation, retired_count)
		VALUES ($1,0) ON CONFLICT (operation) DO NOTHING`, operation)
	if err != nil {
		return 0, err
	}
	inserted, err := claim.RowsAffected()
	if err != nil {
		return 0, err
	}
	var retired int64
	if inserted == 1 {
		update, err := tx.ExecContext(ctx, `UPDATE public.identity_sessions SET active=false WHERE active`)
		if err != nil {
			return 0, err
		}
		retired, err = update.RowsAffected()
		if err != nil {
			return 0, err
		}
		if _, err = tx.ExecContext(ctx, `UPDATE public.identity_restore_session_retirements
			SET retired_count=$2 WHERE operation=$1`, operation, retired); err != nil {
			return 0, err
		}
	} else if err := tx.QueryRowContext(ctx, `SELECT retired_count FROM public.identity_restore_session_retirements
		WHERE operation=$1`, operation).Scan(&retired); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return retired, nil
}

func requireRestoreDatabaseOwner(ctx context.Context, tx *sql.Tx, database, firstTable, secondTable string) error {
	if _, err := tx.ExecContext(ctx, `SET LOCAL search_path TO pg_catalog, pg_temp`); err != nil {
		return err
	}
	var owned bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS (
		SELECT 1 FROM pg_database d WHERE d.datname = current_database()
		AND d.datname::text = $1 AND current_user = session_user AND pg_get_userbyid(d.datdba) = current_user
		AND (SELECT count(*) = 2 FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
		     WHERE n.nspname = 'public' AND c.relkind = 'r' AND c.relowner = d.datdba
		     AND c.relname::text IN ($2,$3))
	)`, database, firstTable, secondTable).Scan(&owned)
	if err != nil {
		return err
	}
	if !owned {
		return errors.New("named recovery database and its owner required")
	}
	return nil
}
