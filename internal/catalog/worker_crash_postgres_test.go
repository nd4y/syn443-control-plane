//go:build postgres

package catalog

import (
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"syscall"
	"testing"
	"time"
)

const (
	outboxWorkerFlag  = "--catalog-outbox-worker"
	outboxFixtureHost = "127.0.0.1:17847" // Only the disposable tools/test_catalog.sh database.
)

var outboxWorkerLogin string // Random restricted login created by this test binary.

type outboxChildInput struct {
	Login string
	Key   []byte
	JobID string
	Now   int64
}

func outboxSession(pid int) string { return "catalog-outbox-test-" + strconv.Itoa(pid) }

// Only the worker child reaches this branch of TestMain. It cannot choose a
// database or role, inherit the owner credentials, or run the SQL fixture setup.
func runOutboxWorkerChild() {
	var in outboxChildInput
	info, err := os.Stdin.Stat()
	if err != nil || info.Mode()&os.ModeNamedPipe == 0 || len(os.Environ()) != 0 ||
		json.NewDecoder(io.LimitReader(os.Stdin, 512)).Decode(&in) != nil ||
		len(in.Login) != 43 || len(in.Key) != 32 || len(in.JobID) != 43 {
		return
	}
	// PostgreSQL can otherwise keep waiting on a lock after a client dies.
	dsn := url.URL{
		Scheme: "postgres", Host: outboxFixtureHost, Path: "/postgres",
		User:     url.UserPassword("syn443_source_worker", in.Login),
		RawQuery: "sslmode=disable&client_connection_check_interval=100ms&lock_timeout=4s&application_name=" + outboxSession(os.Getpid()),
	}
	db, err := sql.Open("pgx", dsn.String())
	if err != nil {
		return
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	store, err := NewStore(db, in.Key)
	clear(in.Key)
	if err != nil || store.RuntimeRole(ctx, true) != nil {
		return
	}
	var isolated bool
	err = db.QueryRowContext(ctx, `SELECT count(*)=1 AND bool_and(id=$1 AND phase='queued' AND kind='manual')
		FROM catalog_jobs`, in.JobID).Scan(&isolated)
	if err != nil || !isolated {
		return
	}
	worker := Worker{Store: store, Clock: func() time.Time { return time.Unix(in.Now, 0).UTC() }}
	_, _ = worker.ProcessOne(ctx)
}

func TestSQLWorkerProcessExitDuringOutboxRecoversOneJob(t *testing.T) {
	if os.Getenv("GITHUB_ACTIONS") != "true" || os.Getenv("SYN443_TEST_DATABASE") != "postgres://postgres@"+outboxFixtureHost+"/postgres?sslmode=disable" {
		t.Fatal("dedicated Actions catalog fixture required")
	}
	api, worker, actor, now, key := databaseFixtureWithKey(t)
	defer clear(key)
	source := mustSource(t, api, actor, sourceExample(now), "create", now)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	job, err := api.Queue(ctx, actor, source.ID, source.Revision, "import", []byte(outboxTestInput), now)
	if err != nil {
		t.Fatal("failed to queue synthetic input")
	}
	block, blockerPID := blockCatalogOutbox(t)
	crashOutboxWorker(t, ctx, blockerPID, &job, key, now)
	if block.Rollback() != nil {
		t.Fatal("outbox barrier did not release")
	}
	assertOutboxRollback(t, api, actor, source, job, now)
	assertOutboxRecovery(t, api, worker, actor, source, job, now)
}

func crashOutboxWorker(t *testing.T, ctx context.Context, blockerPID int, job *Job, key []byte, now time.Time) {
	t.Helper()
	binary, err := os.Executable()
	if err != nil {
		t.Fatal("test binary unavailable")
	}
	cmd := exec.CommandContext(ctx, binary, outboxWorkerFlag)
	cmd.Env = []string{}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal("child input unavailable")
	}
	if err = cmd.Start(); err != nil {
		t.Fatal("worker child failed to start")
	}
	session := outboxSession(cmd.Process.Pid)
	var backendPID int
	defer func() {
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
		waitForOutboxRollback(t, session, backendPID)
	}()
	err = json.NewEncoder(stdin).Encode(outboxChildInput{Login: outboxWorkerLogin, Key: key, JobID: job.ID, Now: now.Unix()})
	if stdin.Close() != nil || err != nil {
		t.Fatal("failed to send synthetic input")
	}

	// Observe the committed lease while the child's uncommitted snapshot,
	// head and acknowledgement are blocked on this test's own outbox lock.
	var observed time.Time
	for {
		observed = time.Now()
		err = fixtureOwner.QueryRowContext(ctx, `SELECT a.pid,j.phase,j.attempts,j.lease,j.lease_until
			FROM pg_stat_activity a CROSS JOIN catalog_jobs j
			WHERE a.datname=current_database() AND a.usename='syn443_source_worker' AND a.application_name=$1
			AND a.wait_event_type='Lock' AND $2::int=ANY(pg_blocking_pids(a.pid))
			AND a.query LIKE '%INSERT INTO catalog_outbox%' AND a.query_start>clock_timestamp()-interval '1 second'
			AND j.id=$3 AND j.phase='running' AND j.attempts=1`, session, blockerPID, job.ID).
			Scan(&backendPID, &job.Phase, &job.Attempts, &job.Lease, &job.LeaseUntil)
		if err == nil {
			break
		}
		if err != sql.ErrNoRows {
			t.Fatal("worker child never reached the blocked outbox insert")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if cmd.Process.Kill() != nil {
		t.Fatal("failed to stop the worker child")
	}
	err = cmd.Wait()
	exit, ok := err.(*exec.ExitError)
	if !ok || exit.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL || time.Since(observed) >= 2*time.Second {
		t.Fatal("worker child did not die before the lock timeout")
	}
}

// Keep the barrier until PostgreSQL itself has discarded the transaction,
// even when observation failed or the original context timed out.
func waitForOutboxRollback(t *testing.T, session string, backendPID int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	for {
		var gone bool
		err := fixtureOwner.QueryRowContext(ctx, `SELECT NOT EXISTS(SELECT FROM pg_stat_activity WHERE pid=$1 OR application_name=$2)
			AND NOT EXISTS(SELECT FROM pg_locks WHERE pid=$1)`, backendPID, session).Scan(&gone)
		if err != nil {
			t.Fatal("lost worker transaction did not roll back")
		}
		if gone {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}
