//go:build postgres

package deviceprovisioning

import (
	"context"
	"database/sql"
	_ "embed"
	"errors"
	"fmt"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
)

//go:embed testdata/local_trial_split_baseline_reader.sql
var testSplitBaselineReaderDDL string

const testSplitBaselineReaderQuery = `SELECT * FROM syn443_test_trial_baseline.read_exact($1,$2,$3,$4,$5)`

func newTestSplitBaselineReader(t *testing.T) *sql.DB {
	t.Helper()
	const role = "syn443_test_trial_baseline_reader"
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	ownerDSN, err := url.Parse(os.Getenv("SYN443_TEST_DATABASE"))
	if err != nil || ownerDSN.Scheme != "postgres" || ownerDSN.Hostname() != "127.0.0.1" {
		t.Fatal("owned disposable PostgreSQL fixture required")
	}
	password, err := random()
	if err != nil {
		t.Fatal("generate disposable reader credential", err)
	}
	var create string
	err = fixtureOwner.QueryRowContext(ctx, `SELECT format(
 'CREATE ROLE %I LOGIN NOINHERIT NOBYPASSRLS NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD %L',$1::text,$2::text)`, role, password).Scan(&create)
	if err != nil {
		t.Fatal("prepare restricted disposable role", err)
	}
	tx, err := fixtureOwner.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal("begin disposable reader setup", err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, create); err != nil {
		t.Fatal("create restricted disposable role")
	}
	if _, err := tx.ExecContext(ctx, testSplitBaselineReaderDDL); err != nil {
		t.Fatal("install test-only exact-holder reader", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal("commit disposable reader fixture", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := fixtureOwner.ExecContext(ctx, `DROP FUNCTION syn443_test_trial_baseline.read_exact(text,text,bigint,bigint,bigint);
 DROP SCHEMA syn443_test_trial_baseline;
 DROP ROLE syn443_test_trial_baseline_reader;`); err != nil {
			t.Error("remove disposable reader and role", err)
		}
	})
	ownerDSN.User = url.UserPassword(role, password)
	reader, err := sql.Open("pgx", ownerDSN.String())
	if err != nil {
		t.Fatal("open restricted disposable reader")
	}
	reader.SetMaxOpenConns(1)
	t.Cleanup(func() { reader.Close() })
	return reader
}

func TestLocalTrialSplitBaselineReaderUsesOrdinaryAcknowledgedPublication(t *testing.T) {
	f, _, e := ordinaryLocalTrialBaseline(t)
	reader := newTestSplitBaselineReader(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	type snapshot struct {
		epoch, accountFloor, deviceFloor, generation int64
		grantHash, envelopeHash, ciphertextHash      string
	}
	ordinary := joinedTrialOrdinarySnapshot(t, e.Device)
	// The reader reports facts about the two domains. Moving the fixture's
	// support head does not make a new ordinary publication or approve a trial.
	if _, err := fixtureOwner.ExecContext(ctx, `UPDATE public.managed_support_status_epoch SET security_epoch=security_epoch+1 WHERE singleton`); err != nil {
		t.Fatal("separate the disposable support epoch from the signed policy epoch", err)
	}
	f.head.Store(e.SecurityEpoch + 1)
	epoch, err := f.epoch(ctx)
	if err != nil {
		t.Fatal("observe independent support epoch", err)
	}
	denied := func(err error) bool {
		var pgErr *pgconn.PgError
		return errors.As(err, &pgErr) && pgErr.Code == "42501"
	}
	probe := func(db *sql.DB, device, key string, revision, supportEpoch int64) *sql.Row {
		return db.QueryRowContext(ctx, testSplitBaselineReaderQuery, device, key, revision, supportEpoch, f.now().UnixMilli())
	}
	read := func() (snapshot, []byte) {
		t.Helper()
		var s snapshot
		var ciphertext []byte
		if err := probe(reader, e.Device, e.KeyThumbprint, e.Revision, epoch).Scan(&s.epoch, &s.accountFloor, &s.deviceFloor,
			&s.grantHash, &s.envelopeHash, &s.generation, &ciphertext); err != nil {
			clear(ciphertext)
			t.Fatal("read the exact input in one restricted MVCC snapshot", err)
		}
		s.ciphertextHash = identity.Hash(ciphertext)
		return s, ciphertext
	}
	before, original := read()
	defer clear(original)
	compact, err := f.n.deviceStore.Open(original, fmt.Sprintf("publication/v1/%s/%d", e.Device, e.Revision))
	if err != nil {
		t.Fatal("open the actual ordinary Publisher ciphertext", err)
	}
	defer clear(compact)
	signed, err := policy.VerifyBound(string(compact), f.device.Roots, e.Device, e.KeyThumbprint, f.now())
	if err != nil || signed.SchemaVersion != 2 || signed.Operation != "configure" || signed.Revision != e.Revision ||
		signed.SecurityEpoch != e.SecurityEpoch || signed.RevocationFloor != e.RevocationFloor || signed.ContentHash != e.ContentHash ||
		identity.Hash(compact) != e.EnvelopeHash || before.epoch != epoch || before.epoch == signed.SecurityEpoch || before.grantHash != e.GrantHash ||
		before.envelopeHash != e.EnvelopeHash || before.generation != e.Generation || before.accountFloor == before.deviceFloor ||
		signed.RevocationFloor >= max(before.accountFloor, before.deviceFloor) {
		t.Fatal("reader must bind distinct live bounds to the genuinely signed and acknowledged policy", err)
	}

	var discarded int64
	for _, attempt := range []struct {
		name                  string
		db                    *sql.DB
		device, key           string
		revision, currentHead int64
	}{
		{"foreign role", fixtureDevice, e.Device, e.KeyThumbprint, e.Revision, epoch},
		{"foreign device", reader, "synthetic-other-device", e.KeyThumbprint, e.Revision, epoch},
		{"foreign key", reader, e.Device, identity.Hash([]byte("synthetic unrelated reader key")), e.Revision, epoch},
		{"different revision", reader, e.Device, e.KeyThumbprint, e.Revision + 1, epoch},
		{"different support epoch", reader, e.Device, e.KeyThumbprint, e.Revision, epoch + 1},
	} {
		if err := probe(attempt.db, attempt.device, attempt.key, attempt.revision, attempt.currentHead).Scan(&discarded); !denied(err) {
			t.Fatal("invalid holder read was not denied by SQL", attempt.name, err)
		}
	}
	if err := reader.QueryRowContext(ctx, `SELECT floor FROM public.managed_support_status_account_floors LIMIT 1`).Scan(&discarded); !denied(err) {
		t.Fatal("restricted reader has unexpected direct table access", err)
	}

	wanted := before
	advance := `UPDATE public.managed_support_status_account_floors SET floor=$2 WHERE owner=$1`
	holder, floor := f.n.target.Owner, before.accountFloor+1
	wanted.accountFloor = floor
	if before.deviceFloor < before.accountFloor {
		advance = `UPDATE public.managed_support_status_device_floors SET floor=$2 WHERE device=$1`
		holder, floor = e.Device, before.deviceFloor+1
		wanted.accountFloor, wanted.deviceFloor = before.accountFloor, floor
	}
	// Only the test owner changes the smaller floor. The separate reader role
	// must see the committed change without depending on the greatest value.
	if _, err := fixtureOwner.ExecContext(ctx, advance, holder, floor); err != nil {
		t.Fatal("advance the smaller floor in the disposable holder", err)
	}
	after, current := read()
	defer clear(current)
	if after != wanted || after == before || max(after.accountFloor, after.deviceFloor) != max(before.accountFloor, before.deviceFloor) ||
		joinedTrialOrdinarySnapshot(t, e.Device) != ordinary {
		t.Fatal("same-maximum drift must be visible without changing the ordinary publication or acknowledgement")
	}
}
