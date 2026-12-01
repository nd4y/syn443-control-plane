package supportreconnectstore

import (
	"context"
	"database/sql"
)

// Keep ordinary commands and housekeeping on the same exact owner boundary.
func owner(ctx context.Context, tx *sql.Tx) error {
	var allowed bool
	err := tx.QueryRowContext(ctx, `SELECT count(*)=7 AND bool_and(current_user=pg_get_userbyid(relowner) AND session_user=pg_get_userbyid(relowner))
	 FROM pg_class WHERE oid IN ('public.managed_support_reconnect_commands'::regclass,'public.managed_support_reconnect_permits'::regclass,
	 'public.managed_support_reconnect_results'::regclass,'public.managed_support_reconnect_incarnations'::regclass,
	 'public.managed_support_status_epoch'::regclass,'public.managed_support_status_account_floors'::regclass,'public.managed_support_status_device_floors'::regclass)`).Scan(&allowed)
	if err != nil || !allowed {
		return ErrDenied
	}
	return nil
}
