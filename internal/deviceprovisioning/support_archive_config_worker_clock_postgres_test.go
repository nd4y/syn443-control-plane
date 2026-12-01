//go:build postgres

package deviceprovisioning

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
)

func TestSupportArchiveConfigClockCoversDelayBeforeSQLInvocation(t *testing.T) {
	f := newArchiveConfigWorkerFixture(t)
	candidate := f.candidate(t)
	defer candidate.clear()
	f.at = f.at.Add(2 * time.Second)
	first, err := f.approve(t, candidate)
	if err != nil {
		t.Fatal("could not approve the immutable fixture", err)
	}
	compact := f.compact(t)
	tx, err := fixtureSigner.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	anchor := time.UnixMilli(first.ApprovedAtMs - 150)
	// Delay the first SQL call after the caller sample. Measuring from
	// function entry would omit this wait and treat the first row as future.
	if _, err := tx.ExecContext(t.Context(), `SELECT pg_sleep(0.35)`); err != nil {
		t.Fatal(err)
	}
	var until, approved, expires int64
	var raw []byte
	var hash string
	err = tx.QueryRowContext(t.Context(), `SELECT authority_until_ms,approval,approval_hash,approved_at_ms,expires_at_ms
		FROM public.managed_support_archive_config_fence($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
		candidate.configArgs(f.f.head.Load(), anchor)...).Scan(&until, &raw, &hash, &approved, &expires)
	if err != nil || !bytes.Equal(raw, compact) || hash != first.ApprovalHash || approved != first.ApprovedAtMs ||
		expires != first.ExpiresAtMs || until != expires {
		t.Fatal("elapsed time before SQL entry lost the first durable approval", err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	// The worker still verifies against its fresh local clock after SQL.
	// A genuinely future signature must stay unusable.
	f.at = time.UnixMilli(first.ApprovedAtMs - 500)
	if _, err = f.approve(t, candidate); !errors.Is(err, enrollment.ErrDenied) {
		t.Fatal("future authority became usable", err)
	}
	f.at = time.UnixMilli(first.ApprovedAtMs + 750)
	if retry, err := f.approve(t, candidate); err != nil || retry != first || !bytes.Equal(compact, f.compact(t)) {
		t.Fatal("exact approved bytes changed after retry", err)
	}
	f.state(t, 0, 1, 1)
}
