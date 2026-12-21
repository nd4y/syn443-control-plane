//go:build postgres

package enrollment

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/supportchat"
)

func TestChatUploadLimitsOwnerOnlyCASAuditAndMigration(t *testing.T) {
	ctx := t.Context()
	original, base, err := supportchat.CurrentUploadLimits(ctx, fixtureOwner)
	if err != nil {
		t.Fatal(err)
	}
	var audits int64
	if err = fixtureOwner.QueryRowContext(ctx, `SELECT count(*) FROM chat_upload_limits_audit`).Scan(&audits); err != nil {
		t.Fatal(err)
	}
	// Restore by another audited transition, never by rewinding the singleton
	// revision or deleting history shared by this package's PostgreSQL tests.
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		current, revision, err := supportchat.CurrentUploadLimits(cleanup, fixtureOwner)
		if err != nil {
			t.Error(err)
			return
		}
		if current != original {
			if _, err := supportchat.ConfigureUploadLimits(cleanup, fixtureOwner, revision, original); err != nil {
				t.Error("restore original upload limits", err)
				return
			}
		}
		if got, _, err := supportchat.CurrentUploadLimits(cleanup, fixtureOwner); err != nil || got != original {
			t.Error("original upload limits not restored", err)
		}
	})
	updated := supportchat.UploadLimits{
		PendingCount: 7, PendingBytes: 3 * supportchat.MaxFileBytes, TotalBytes: 32 * supportchat.MaxFileBytes,
		SharedCount: 450, SharedBytes: 35 * supportchat.MaxFileBytes, LifetimeHours: 23,
	}
	if updated == original {
		updated.LifetimeHours = 22
	}
	revision, err := supportchat.ConfigureUploadLimits(ctx, fixtureOwner, base, updated)
	if err != nil || revision != base+1 {
		t.Fatal("owner update did not advance exactly one revision", err)
	}
	// Compare whole JSON objects, rejecting extra columns or application metadata.
	auditJSON := func(l supportchat.UploadLimits) string {
		t.Helper()
		raw, err := json.Marshal(map[string]int64{
			"pending_count": l.PendingCount, "pending_bytes": l.PendingBytes, "total_bytes": l.TotalBytes,
			"shared_count": l.SharedCount, "shared_bytes": l.SharedBytes, "lifetime_hours": l.LifetimeHours,
		})
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	before, after := auditJSON(original), auditJSON(updated)
	var recorded time.Time
	verify := func() {
		t.Helper()
		if got, rev, err := supportchat.CurrentUploadLimits(ctx, fixtureAPI); err != nil || got != updated || rev != revision {
			t.Fatal("runtime did not read the committed limits", err)
		}
		var at time.Time
		err := fixtureOwner.QueryRowContext(ctx, `SELECT changed_at FROM chat_upload_limits_audit
 WHERE revision=$1 AND changed_by=current_user AND isfinite(changed_at)
 AND previous_limits=$2::jsonb AND new_limits=$3::jsonb
 AND (SELECT count(*) FROM chat_upload_limits_audit)=$4`, revision, before, after, audits+1).Scan(&at)
		if err != nil || at.IsZero() || !recorded.IsZero() && !at.Equal(recorded) {
			t.Fatal("missing, duplicated or rewritten owner audit", err)
		}
		recorded = at
	}
	verify()
	if same, err := supportchat.ConfigureUploadLimits(ctx, fixtureOwner, revision, updated); err != nil || same != revision {
		t.Fatal("unchanged limits should not advance the revision", err)
	}
	for _, limits := range []supportchat.UploadLimits{original, updated} {
		if _, err := supportchat.ConfigureUploadLimits(ctx, fixtureOwner, base, limits); !errors.Is(err, supportchat.ErrConflict) {
			t.Fatal("stale revision accepted", err)
		}
	}
	verify()
	if _, err := fixtureOwner.ExecContext(ctx, supportchat.Schema+"\n"+supportchat.Roles); err != nil {
		t.Fatal("repeat support chat migration", err)
	}
	verify()

	requireState := func(op string, err error, want string) {
		t.Helper()
		var pg interface{ SQLState() string }
		if !errors.As(err, &pg) || pg.SQLState() != want {
			t.Fatalf("%s did not fail with SQLSTATE %s", op, want)
		}
	}
	_, err = supportchat.ConfigureUploadLimits(ctx, fixtureAPI, revision, original)
	requireState("API configure", err, "42501")
	// A failed SELECT * or multi-column update alone would miss an accidental
	// grant on one sensitive column.
	var excess bool
	err = fixtureAPI.QueryRowContext(ctx, `SELECT
 has_any_column_privilege('chat_upload_limits_audit','SELECT,INSERT,UPDATE')
 OR has_table_privilege('chat_upload_limits_audit','DELETE,TRUNCATE')
 OR has_any_column_privilege('chat_upload_limits','INSERT')
 OR has_table_privilege('chat_upload_limits','DELETE,TRUNCATE')
 OR EXISTS (SELECT FROM pg_attribute WHERE attrelid='chat_upload_limits'::regclass
   AND attnum>0 AND NOT attisdropped AND attname<>'lock_guard'
   AND has_column_privilege(attrelid,attnum,'UPDATE'))`).Scan(&excess)
	if err != nil || excess {
		t.Fatal("API has excess limits or audit privileges", err)
	}
	// Roll back even if a privilege regression accidentally permits a write.
	probe := func(op, statement, want string, args ...any) {
		t.Helper()
		tx, err := fixtureAPI.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		_, err = tx.ExecContext(ctx, statement, args...)
		requireState(op, err, want)
	}
	probe("limits update", `UPDATE chat_upload_limits SET lifetime_hours=17`, "42501")
	probe("limits revision", `UPDATE chat_upload_limits SET revision=revision+1`, "42501")
	probe("limits replacement", `INSERT INTO chat_upload_limits SELECT * FROM chat_upload_limits`, "42501")
	probe("limits removal", `DELETE FROM chat_upload_limits`, "42501")
	probe("guard value substitution", `UPDATE chat_upload_limits SET lock_guard=1`, "23514")
	probe("audit read", `SELECT * FROM chat_upload_limits_audit`, "42501")
	probe("audit forgery", `INSERT INTO chat_upload_limits_audit(revision,changed_by,previous_limits,new_limits)
 VALUES($1,'synthetic',$2::jsonb,$3::jsonb)`, "42501", revision+1, after, before)
	probe("audit replacement", `UPDATE chat_upload_limits_audit SET new_limits=$1::jsonb`, "42501", before)
	probe("audit removal", `DELETE FROM chat_upload_limits_audit`, "42501")
	verify()

	// A rejected audit insert must abort the limits update in the same transaction.
	if _, err = fixtureOwner.ExecContext(ctx, `ALTER TABLE chat_upload_limits_audit
 ADD CONSTRAINT fixture_reject_upload_limits_audit CHECK (false) NOT VALID`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := fixtureOwner.Exec(`ALTER TABLE chat_upload_limits_audit DROP CONSTRAINT fixture_reject_upload_limits_audit`); err != nil {
			t.Error(err)
		}
	})
	_, err = supportchat.ConfigureUploadLimits(ctx, fixtureOwner, revision, original)
	requireState("audit insert", err, "23514")
	verify()
}
