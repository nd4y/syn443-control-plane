//go:build postgres

package deviceprovisioning

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/nd4y/syn443-control-plane/internal/identity"
)

const witnessClockNotice = "synthetic local trial witness clock fence"

func checkWitnessClockArithmetic(t *testing.T) {
	t.Helper()
	var definition string
	if err := fixtureOwner.QueryRowContext(t.Context(), `SELECT pg_get_functiondef(
  'public.managed_local_trial_admission_clock(bigint)'::regprocedure)`).Scan(&definition); err != nil {
		t.Fatal("read disposable PostgreSQL clock function")
	}
	const elapsed = "greatest(0,floor(extract(epoch FROM clock_timestamp()-transaction_timestamp())*1000))::bigint"
	if strings.Count(definition, elapsed) != 1 {
		t.Fatal("disposable diagnostic clock expression changed")
	}
	// Supply a fixed elapsed interval to the existing PostgreSQL expression.
	// The request precedes the SQL check even in the split-millisecond case.
	expression := strings.Replace(elapsed, "clock_timestamp()-transaction_timestamp()", "$2::interval", 1)
	for _, item := range []struct {
		anchorPhase time.Duration
		wantAhead   int64
	}{{0, 0}, {900 * time.Microsecond, 1}} {
		anchor := time.Unix(1, item.anchorPhase.Nanoseconds())
		requested := anchor.Add(4200 * time.Microsecond).UnixMilli()
		var sqlAt int64
		if err := fixtureOwner.QueryRowContext(t.Context(), "SELECT $1::bigint+"+expression,
			anchor.UnixMilli(), "4.550 milliseconds").Scan(&sqlAt); err != nil {
			t.Fatal("evaluate disposable PostgreSQL clock expression")
		}
		if requested > anchor.Add(4550*time.Microsecond).UnixMilli() || requested-sqlAt != item.wantAhead {
			t.Fatal("unexpected synthetic PostgreSQL clock predicate")
		}
	}
	t.Log("synthetic witness clock arithmetic aligned=accepted split=denied_ahead_one")
}

func installWitnessClockNotice(t *testing.T) {
	t.Helper()
	var definition string
	if err := fixtureOwner.QueryRowContext(t.Context(), `SELECT pg_get_functiondef(
  'public.managed_local_trial_witness_record(bytea,text,bigint)'::regprocedure)`).Scan(&definition); err != nil {
		t.Fatal("read disposable PostgreSQL witness function")
	}
	const fence = ` OR cutoff<=at_ms OR cutoff-(q->>'requestedAtMs')::bigint NOT BETWEEN 1 AND 180000 THEN
  RAISE EXCEPTION 'local trial denied' USING ERRCODE='42501'; END IF;`
	const observe = ` OR cutoff<=at_ms OR cutoff-(q->>'requestedAtMs')::bigint NOT BETWEEN 1 AND 180000 THEN
  RAISE NOTICE USING MESSAGE='synthetic local trial witness clock fence', DETAIL=(CASE
   WHEN (q->>'requestedAtMs')::bigint IS NULL THEN 'missing_request'
   WHEN (q->>'requestedAtMs')::bigint<p_anchor THEN 'request_before_anchor'
   WHEN (q->>'requestedAtMs')::bigint=at_ms+1 THEN 'request_ahead_one'
   WHEN (q->>'requestedAtMs')::bigint>at_ms THEN 'request_ahead_more'
   WHEN cutoff<=at_ms THEN 'cutoff_expired'
   ELSE 'lifetime_outside_bounds' END);
  RAISE EXCEPTION 'local trial denied' USING ERRCODE='42501'; END IF;`
	if strings.Count(definition, fence) != 1 {
		t.Fatal("disposable diagnostic guard changed")
	}
	t.Cleanup(func() {
		if _, err := fixtureOwner.Exec(definition); err != nil {
			t.Error("restore exact disposable function")
		}
	})
	if _, err := fixtureOwner.ExecContext(t.Context(), strings.Replace(definition, fence, observe, 1)); err != nil {
		t.Fatal("install disposable clock notice")
	}
}

func captureWitnessClockNotices(t *testing.T, f *trialAdmissionFixture) <-chan string {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	original := f.device.Store.DB
	conn, err := original.Conn(ctx)
	if err != nil {
		t.Fatal("borrow disposable identity connection")
	}
	defer conn.Close()
	var config *pgx.ConnConfig
	if err := conn.Raw(func(driver any) error {
		config = driver.(*stdlib.Conn).Conn().Config()
		return nil
	}); err != nil {
		t.Fatal("read disposable identity connection configuration")
	}
	notices := make(chan string, 1)
	config.OnNotice = func(_ *pgconn.PgConn, notice *pgconn.Notice) {
		if notice.Message != witnessClockNotice {
			return
		}
		switch notice.Detail {
		case "missing_request", "request_before_anchor", "request_ahead_one", "request_ahead_more", "cutoff_expired", "lifetime_outside_bounds":
			select {
			case notices <- notice.Detail:
			default:
			}
		}
	}
	db := stdlib.OpenDB(*config)
	db.SetMaxOpenConns(1)
	t.Cleanup(func() {
		f.device.Store.DB = original
		_ = db.Close()
	})
	if _, err := db.ExecContext(ctx, `SET client_min_messages TO NOTICE`); err != nil {
		t.Fatal("warm disposable identity connection")
	}
	f.device.Store.DB = db
	return notices
}

func TestLocalTrialWitnessClockDiagnosticPostgres(t *testing.T) {
	if os.Getenv("GITHUB_ACTIONS") != "true" || os.Getenv("SYN443_RESTORE_FIXTURE_CONTAINER") == "" {
		t.Fatal("disposable Actions PostgreSQL fixture required")
	}
	f := newTrialAdmissionFixture(t)
	checkWitnessClockArithmetic(t)
	installWitnessClockNotice(t)
	notices := captureWitnessClockNotices(t, f)
	if err := f.device.InstallLocalTrialBootstrapWitness(t.Context(), f.epoch); err != nil {
		t.Fatal("install synthetic witness")
	}
	sample := func(phase time.Duration) {
		at := f.now().Truncate(time.Millisecond).Add(phase)
		f.device.Clock = func() time.Time { return at }
	}
	observed := func() string {
		select {
		case reason := <-notices:
			return reason
		default:
			return "no_clock_notice"
		}
	}
	call := func(body []byte) (*httptest.ResponseRecorder, string) {
		reply := f.deviceCall(t, http.MethodPost, trialWitnessPath, body, f.n.f.phone, true)
		return reply, observed()
	}
	profile, _, renew := seedRenewableTrialBootstrapWitnessProfile(t, f, f.now())
	firstBody := trialBootstrapWitnessBody(t, f, profile)
	sample(0)
	first, reason := call(firstBody)
	if first.Code != http.StatusOK || reason != "no_clock_notice" {
		t.Fatalf("synthetic witness clock stage=first status=%d predicate=%s", first.Code, reason)
	}
	receipt := readTrialBootstrapWitnessReply(t, first, 2)

	f.request.TrialID = identity.Hash([]byte("synthetic witness clock successor"))
	next := trialBootstrapWitnessBody(t, f, renew(f.now()))
	phases := []time.Duration{0, 125, 250, 375, 500, 625, 750, 999}
	reasonCounts := map[string]int{}
	deadline := time.Now().Add(20 * time.Second)
	for attempt := range 64 {
		if time.Now().After(deadline) {
			t.Fatal("synthetic occupied witness sampling exceeded time budget")
		}
		phase := phases[attempt%len(phases)] * time.Microsecond
		sample(phase)
		reply, reason := call(next)
		if reply.Code == http.StatusConflict && reason == "no_clock_notice" {
			continue
		}
		t.Logf("synthetic witness clock stage=occupied attempt=%d phase_us=%d status=%d predicate=%s",
			attempt+1, phase.Microseconds(), reply.Code, reason)
		if reply.Code != http.StatusForbidden || reason == "no_clock_notice" {
			t.Fatal("unclassified synthetic occupied witness result")
		}
		reasonCounts[reason]++
	}
	t.Logf("synthetic witness clock summary occupied_attempts=64 ahead_one=%d ahead_more=%d", reasonCounts["request_ahead_one"], reasonCounts["request_ahead_more"])

	wait := receipt.ExpiresAtMs - f.now().UnixMilli()
	if wait <= 0 || wait > 180000 {
		t.Fatal("synthetic fixture lost the intended occupied interval")
	}
	f.offset.Add(int64(time.Duration(wait+20) * time.Millisecond))
	sample(0)
	after, reason := call(next)
	t.Logf("synthetic witness clock stage=expired phase_us=0 status=%d predicate=%s", after.Code, reason)
	if after.Code != http.StatusOK || reason != "no_clock_notice" {
		t.Fatal("synthetic expired witness positive control did not complete")
	}
	readTrialBootstrapWitnessReply(t, after, 2)
}
