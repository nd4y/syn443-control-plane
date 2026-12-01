//go:build postgres

package deviceprovisioning

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"database/sql"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusstore"
)

func statusNoIssue(t *testing.T, f *statusStoreFixture) {
	t.Helper()
	var permits, audits int
	if err := fixtureOwner.QueryRow(`SELECT (SELECT count(*) FROM managed_support_status_permits WHERE command_id=$1),
	 (SELECT count(*) FROM catalog_audit WHERE action='support.status.permit.issue')`, f.command.CommandID).Scan(&permits, &audits); err != nil || permits != 0 || audits != 0 {
		t.Fatal("denied issue retained permit or successful audit")
	}
	if state, results := statusStored(t, f.command.CommandID); state != "requested" || results != 0 {
		t.Fatal("denied issue changed pending command")
	}
}

func TestSupportStatusPermitFirstSignatureAndExactRetry(t *testing.T) {
	f := newStatusStoreFixture(t)
	f.createCommand(t)
	type outcome struct {
		permit supportstatusstore.IssuedPermit
		err    error
	}
	start, done := make(chan struct{}), make(chan outcome, 2)
	for range 2 {
		go func() {
			<-start
			p, err := f.store.Issue(context.Background(), "status-issue-0001", f.command.CommandID, f.approval, f.issuer, f.now)
			done <- outcome{p, err}
		}()
	}
	close(start)
	a, b := <-done, <-done
	if a.err != nil || b.err != nil || a.permit != b.permit {
		t.Fatal("concurrent issuance did not preserve first exact signature")
	}
	var signed, approval []byte
	var hash, approvalHash string
	var count int
	if err := fixtureOwner.QueryRow(`SELECT permit,permit_hash,approval,approval_hash,(SELECT count(*) FROM managed_support_status_permits)
	 FROM managed_support_status_permits WHERE command_id=$1`, f.command.CommandID).Scan(&signed, &hash, &approval, &approvalHash, &count); err != nil || count != 1 ||
		!bytes.Equal(signed, []byte(a.permit.Compact)) || hash != identity.Hash(signed) || hash != a.permit.Hash ||
		!bytes.Equal(approval, []byte(f.approval)) || approvalHash != identity.Hash(approval) {
		t.Fatal("first CONFIG/POLICY bytes and digests were not stored exactly")
	}
	// The original approval is now older than the freshness window. A retry
	// needs current public trust/authority, but must never need a signing key.
	publicOnly := f.issuer
	publicOnly.PolicyKey = nil
	if p, err := f.store.Issue(context.Background(), "status-issue-retry", f.command.CommandID, f.approval, publicOnly, f.now.Add(4*time.Minute)); err != nil || p != a.permit {
		t.Fatal("valid explicit retry resigned or renewed first permit")
	}
	changed, err := policy.IssueSupportStatusApproval(f.command, f.actor, "config-test", f.configKey, f.command.ExpiresAtMs, f.now.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.store.Issue(context.Background(), "status-issue-changed", f.command.CommandID, changed, f.issuer, f.now.Add(time.Second)); !errors.Is(err, supportstatus.ErrConflict) {
		t.Fatal("replacement approval overwrote the immutable issuance")
	}
	f.result.PermitHash = a.permit.Hash
	f.result.CapturedAfterMs, f.result.CapturedBeforeMs = a.permit.IssuedAtMs, a.permit.IssuedAtMs
	r, err := f.accept(f.now)
	if err != nil {
		t.Fatal(err)
	}
	f.roots = nil
	if retry, err := f.accept(f.now.Add(6 * time.Minute)); err != nil || retry != r {
		t.Fatal("historical exact result retry required fresh signature or renewed receipt")
	}
	if _, err = fixtureOwner.Exec(`DELETE FROM catalog_acl WHERE actor=$1 AND action=$2`, f.actor, supportstatus.RequestGrant); err != nil {
		t.Fatal(err)
	}
	if _, err = f.accept(f.now.Add(6 * time.Minute)); !errors.Is(err, supportstatusstore.ErrDenied) {
		t.Fatal("historical result retry bypassed current original authority")
	}
}

func TestSupportStatusPermitRejectsUntrustedOrUnissuedResult(t *testing.T) {
	for _, change := range []string{"foreign-config-root", "foreign-policy-root", "same-config-policy-key", "wrong-actor", "wrong-command", "stale-approval", "absent-issuance"} {
		t.Run(change, func(t *testing.T) {
			f := newStatusStoreFixture(t)
			f.createCommand(t)
			issuer, approval, at := f.issuer, f.approval, f.now
			foreign, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			switch change {
			case "foreign-config-root":
				issuer.ConfigRoots = map[string]*ecdsa.PublicKey{"config-test": &foreign.PublicKey}
			case "foreign-policy-root":
				issuer.PolicyRoots = map[string]*ecdsa.PublicKey{"policy-test": &foreign.PublicKey}
			case "same-config-policy-key":
				issuer.PolicyKey = f.configKey
				issuer.PolicyRoots = map[string]*ecdsa.PublicKey{"policy-test": &f.configKey.PublicKey}
			case "wrong-actor":
				approval, err = policy.IssueSupportStatusApproval(f.command, identity.Hash([]byte("synthetic other actor")), "config-test", f.configKey, f.command.ExpiresAtMs, f.now)
			case "wrong-command":
				other := f.command
				other.CommandID = identity.Hash([]byte("synthetic other command"))
				approval, err = policy.IssueSupportStatusApproval(other, f.actor, "config-test", f.configKey, other.ExpiresAtMs, f.now)
			case "stale-approval":
				at = f.now.Add(181 * time.Second)
			case "absent-issuance":
				// Even a correctly signed POLICY token is not a stored issuance.
				var signed string
				signed, err = policy.IssueSupportStatusPermit(f.command, f.actor, approval, issuer.ConfigRoots, issuer.PolicyKeyID, issuer.PolicyKey, f.command.ExpiresAtMs, f.now)
				f.result.PermitHash = identity.Hash([]byte(signed))
			}
			if err != nil {
				t.Fatal(err)
			}
			if change == "absent-issuance" {
				_, err = f.accept(f.now)
			} else {
				_, err = f.store.Issue(context.Background(), "status-issue-denied", f.command.CommandID, approval, issuer, at)
			}
			if !errors.Is(err, supportstatusstore.ErrDenied) {
				t.Fatal("untrusted, mismatched or unissued authorization accepted")
			}
			statusNoIssue(t, f)
		})
	}
	t.Run("different-valid-signature-is-not-the-stored-offer", func(t *testing.T) {
		f := newStatusStoreFixture(t)
		f.create(t)
		signed, err := policy.IssueSupportStatusPermit(f.command, f.actor, f.approval, f.issuer.ConfigRoots, f.issuer.PolicyKeyID, f.issuer.PolicyKey, f.command.ExpiresAtMs, f.now.Add(time.Second))
		if err != nil {
			t.Fatal(err)
		}
		f.result.PermitHash = identity.Hash([]byte(signed))
		if _, err = f.accept(f.now.Add(2 * time.Second)); !errors.Is(err, supportstatusstore.ErrDenied) {
			t.Fatal("caller substituted a different valid POLICY signature")
		}
		if state, count := statusStored(t, f.command.CommandID); state != "requested" || count != 0 {
			t.Fatal("substituted offer changed receipt")
		}
	})
}

type statusRevalidationOnly struct{ check statusGuardFunc }

func (g statusRevalidationOnly) Revalidate(ctx context.Context, tx *sql.Tx, c supportstatusstore.Check, at time.Time) error {
	return g.check(ctx, tx, c, at)
}

func TestSupportStatusPermitCurrentAuthorityAndDeadline(t *testing.T) {
	t.Run("deadline-clamped-and-never-reissued", func(t *testing.T) {
		f := newStatusStoreFixture(t)
		f.createCommand(t)
		until := f.now.Add(2 * time.Minute)
		if _, err := fixtureOwner.Exec(`UPDATE catalog_acl SET expires=$1 WHERE actor=$2 AND action=$3`, until.Unix(), f.actor, supportstatus.RequestGrant); err != nil {
			t.Fatal(err)
		}
		issued := f.issue(t)
		if issued.ExpiresAtMs != until.UnixMilli() {
			t.Fatal("permit exceeded live exact grant deadline")
		}
		// Restoring the same grant's deadline cannot revive an expired offer.
		if _, err := fixtureOwner.Exec(`UPDATE catalog_acl SET expires=$1 WHERE actor=$2 AND action=$3`, f.now.Add(time.Hour).Unix(), f.actor, supportstatus.RequestGrant); err != nil {
			t.Fatal(err)
		}
		if _, err := f.store.Issue(context.Background(), "status-issue-expired", f.command.CommandID, f.approval, f.issuer, until); !errors.Is(err, supportstatusstore.ErrDenied) {
			t.Fatal("explicit retry renewed expired first permit")
		}
		var expiry int64
		if err := fixtureOwner.QueryRow(`SELECT expires_at_ms FROM managed_support_status_permits WHERE command_id=$1`, f.command.CommandID).Scan(&expiry); err != nil || expiry != issued.ExpiresAtMs {
			t.Fatal("expired retry changed first lease")
		}
	})
	t.Run("required-final-check-rolls-back-first-permit", func(t *testing.T) {
		f := newStatusStoreFixture(t)
		f.createCommand(t)
		var calls atomic.Int32
		guard := statusGuardFunc(func(ctx context.Context, tx *sql.Tx, c supportstatusstore.Check, at time.Time) error {
			if calls.Add(1) == 3 {
				return supportstatusstore.ErrDenied
			}
			return f.guard(ctx, tx, c, at)
		})
		store, err := supportstatusstore.New(fixtureOwner, guard)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = store.Issue(context.Background(), "status-issue-final", f.command.CommandID, f.approval, f.issuer, f.now); !errors.Is(err, supportstatusstore.ErrDenied) || calls.Load() != 3 {
			t.Fatal("issuance skipped final authority check")
		}
		statusNoIssue(t, f)
	})
	t.Run("missing-transactional-deadline-provider", func(t *testing.T) {
		f := newStatusStoreFixture(t)
		f.createCommand(t)
		store, err := supportstatusstore.New(fixtureOwner, statusRevalidationOnly{f.guard})
		if err != nil {
			t.Fatal(err)
		}
		if _, err = store.Issue(context.Background(), "status-issue-noguard", f.command.CommandID, f.approval, f.issuer, f.now); !errors.Is(err, supportstatusstore.ErrDenied) {
			t.Fatal("issuance accepted a caller-provided authority deadline")
		}
		statusNoIssue(t, f)
	})
	t.Run("deadline-crossed-after-required-audit", func(t *testing.T) {
		f := newStatusStoreFixture(t)
		f.createCommand(t)
		at := time.UnixMilli(f.command.ExpiresAtMs - 1000)
		approval, err := policy.IssueSupportStatusApproval(f.command, f.actor, "config-test", f.configKey, f.command.ExpiresAtMs, at)
		if err != nil {
			t.Fatal(err)
		}
		var calls atomic.Int32
		var observedAudit atomic.Bool
		guard := statusGuardFunc(func(ctx context.Context, tx *sql.Tx, c supportstatusstore.Check, checkedAt time.Time) error {
			if calls.Add(1) == 3 {
				var audit int
				if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM catalog_audit WHERE action='support.status.permit.issue'`).Scan(&audit); err != nil || audit != 1 {
					return supportstatusstore.ErrDenied
				}
				observedAudit.Store(true)
				time.Sleep(1010 * time.Millisecond)
			}
			return f.guard(ctx, tx, c, checkedAt)
		})
		store, err := supportstatusstore.New(fixtureOwner, guard)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = store.Issue(context.Background(), "status-issue-deadline", f.command.CommandID, approval, f.issuer, at); !errors.Is(err, supportstatusstore.ErrDenied) || calls.Load() != 3 || !observedAudit.Load() {
			t.Fatal("issuance did not recheck elapsed time after audit/final authority")
		}
		statusNoIssue(t, f)
	})
}

func TestSupportStatusPermitSerializesCancellationExpiryAndRevocation(t *testing.T) {
	t.Run("cancel-versus-issue", func(t *testing.T) {
		f := newStatusStoreFixture(t)
		f.createCommand(t)
		start, issued, canceled := make(chan struct{}), make(chan error, 1), make(chan error, 1)
		go func() {
			<-start
			_, e := f.store.Issue(context.Background(), "status-issue-race", f.command.CommandID, f.approval, f.issuer, f.now)
			issued <- e
		}()
		go func() {
			<-start
			_, e := f.store.Cancel(context.Background(), f.actor, "status-cancel-race", f.command.CommandID, f.now)
			canceled <- e
		}()
		close(start)
		issueErr, cancelErr := <-issued, <-canceled
		if cancelErr != nil || issueErr != nil && !errors.Is(issueErr, supportstatus.ErrConflict) {
			t.Fatal("issuance/cancellation did not serialize")
		}
		// Signing may win first, but can never make the command executable
		// after cancellation commits. The immutable first row is retained.
		var count int
		if err := fixtureOwner.QueryRow(`SELECT count(*) FROM managed_support_status_permits`).Scan(&count); err != nil || (count == 1) != (issueErr == nil) {
			t.Fatal("issuance race lost or fabricated the first signed row")
		}
		if state, results := statusStored(t, f.command.CommandID); state != "canceled" || results != 0 {
			t.Fatal("issuance revived a canceled command")
		}
		if _, err := f.store.Issue(context.Background(), "status-issue-retry", f.command.CommandID, f.approval, f.issuer, f.now); !errors.Is(err, supportstatus.ErrConflict) {
			t.Fatal("canceled command returned a live offer")
		}
		if _, err := f.accept(f.now); !errors.Is(err, supportstatus.ErrConflict) {
			t.Fatal("canceled command accepted a result")
		}
	})
	t.Run("expiry-during-command-lock-wait", func(t *testing.T) {
		f := newStatusStoreFixture(t)
		f.createCommand(t)
		at := time.UnixMilli(f.command.ExpiresAtMs - 20)
		approval, err := policy.IssueSupportStatusApproval(f.command, f.actor, "config-test", f.configKey, f.command.ExpiresAtMs, at)
		if err != nil {
			t.Fatal(err)
		}
		lock, err := fixtureOwner.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer lock.Rollback()
		key := "support-status/" + f.command.CommandID
		if _, err = lock.Exec(`SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, key); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() {
			_, e := f.store.Issue(context.Background(), "status-issue-race", f.command.CommandID, approval, f.issuer, at)
			done <- e
		}()
		waitStatusLock(t, key)
		time.Sleep(25 * time.Millisecond)
		if err = lock.Commit(); err != nil {
			t.Fatal(err)
		}
		if err = <-done; !errors.Is(err, supportstatusstore.ErrDenied) {
			t.Fatal("first issuance survived deadline during lock wait")
		}
		statusNoIssue(t, f)
	})
	t.Run("grant-rotation-during-authority-lock-wait", func(t *testing.T) {
		f := newStatusStoreFixture(t)
		f.createCommand(t)
		lock, err := fixtureOwner.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer lock.Rollback()
		var owner string
		if err = lock.QueryRow(`SELECT owner FROM identity_accounts WHERE owner=$1 FOR UPDATE`, f.owner).Scan(&owner); err != nil {
			t.Fatal(err)
		}
		var xid int64
		if err = lock.QueryRow(`SELECT txid_current()`).Scan(&xid); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() {
			_, e := f.store.Issue(context.Background(), "status-issue-race", f.command.CommandID, f.approval, f.issuer, f.now)
			done <- e
		}()
		waitStatusAuthorityLock(t, xid)
		if _, err = lock.Exec(`UPDATE identity_accounts SET grant_hash=$1 WHERE owner=$2`, identity.Hash([]byte("synthetic issuance grant rotation")), f.owner); err != nil {
			t.Fatal(err)
		}
		if err = lock.Commit(); err != nil {
			t.Fatal(err)
		}
		if err = <-done; !errors.Is(err, supportstatusstore.ErrDenied) {
			t.Fatal("issuance used authority read before grant rotation")
		}
		statusNoIssue(t, f)
	})
}
