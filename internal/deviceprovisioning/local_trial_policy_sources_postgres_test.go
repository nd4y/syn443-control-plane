//go:build postgres

package deviceprovisioning

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/catalog"
	"github.com/nd4y/syn443-control-plane/internal/identity"
)

// The explicit trial ACL stays valid throughout. Only an independent input of
// CONFIG's compiler changes, after the signed approval has been committed.
func withdrawTrialCompilerInput(t *testing.T, x *authenticatedTrialPolicyFixture, change string) {
	t.Helper()
	var result sql.Result
	var err error
	switch change {
	case "source":
		result, err = fixtureOwner.ExecContext(t.Context(), `UPDATE catalog_sources SET access_state='revoked' WHERE id=$1 AND access_state='allowed'`, x.f.n.source.ID)
	case "revision":
		// A new dependency revision with identical engine bytes is not the
		// reviewed source. The original signed preview still binds both.
		result, err = fixtureOwner.ExecContext(t.Context(), `INSERT INTO catalog_share_heads(source_id,revision) VALUES($1,1) ON CONFLICT(source_id) DO UPDATE SET revision=catalog_share_heads.revision+1`, x.f.n.source.ID)
	case "preview":
		result, err = fixtureOwner.ExecContext(t.Context(), `DELETE FROM catalog_acl WHERE actor=$1 AND action='*' AND target_kind='*' AND target_id='*'`, x.f.n.actor.ID)
	default:
		t.Fatal("unknown fixture change")
	}
	if err != nil {
		t.Fatal("withdraw compiler permission", err)
	}
	if count, err := result.RowsAffected(); err != nil || count != 1 {
		t.Fatal("expected a single changed compiler input", count, err)
	}
}

func TestLocalTrialPolicySourcesRejectWithdrawalAfterApproval(t *testing.T) {
	for _, change := range []string{"source", "preview", "revision"} {
		t.Run(change, func(t *testing.T) {
			x := newAuthenticatedTrialPolicyFixture(t)
			x.approve(t)
			withdrawTrialCompilerInput(t, x, change)
			issuer, auth := x.issuer(t, x.f.control.Verifier)
			if a, err := auth.CapturePolicyAdmission(t.Context(), x.id, x.f.now()); err == nil || a != (LocalTrialConfigAdmission{}) {
				t.Fatal("signed preview replaced live source authorization")
			}
			x.reject(t, issuer)
			x.check(t, 1, 1, 0)
		})
	}
}

type trialSourceCommitBoundary struct {
	LocalTrialPolicyOwner
	before, after func()
	commits       int
}

func (b *trialSourceCommitBoundary) CommitFirst(ctx context.Context, s LocalTrialPolicySnapshot, proposal LocalTrialFirstCompact, at time.Time) (LocalTrialFirstCompact, error) {
	b.commits++
	if b.before != nil {
		b.before()
	}
	first, err := b.LocalTrialPolicyOwner.CommitFirst(ctx, s, proposal, at)
	if err == nil && b.after != nil {
		b.after()
	}
	return first, err
}

func TestLocalTrialPolicySourcesRejectWithdrawalBeforeCommitFirst(t *testing.T) {
	for _, changed := range []string{"before-commit", "after-commit"} {
		t.Run(changed, func(t *testing.T) {
			x := newAuthenticatedTrialPolicyFixture(t)
			x.approve(t)
			issuer, _ := x.issuer(t, x.f.control.Verifier)
			b := &trialSourceCommitBoundary{LocalTrialPolicyOwner: issuer.owner}
			withdrawn := false
			withdraw := func() {
				withdrawTrialCompilerInput(t, x, "source")
				withdrawn = true
			}
			want := 0
			if changed == "before-commit" {
				b.before = withdraw
			} else {
				b.after = withdraw
				want = 1
			}
			issuer.owner = b
			x.reject(t, issuer)
			if b.commits != 1 || !withdrawn {
				t.Fatal("did not reach the intended first-commit boundary")
			}
			x.check(t, 1, 1, want)
			cold, _ := x.issuer(t, x.f.control.Verifier)
			x.reject(t, cold)
			x.check(t, 1, 1, want)
		})
	}
}

func TestLocalTrialPolicySourcesFenceCapturedDependencies(t *testing.T) {
	for _, change := range []string{"source", "preview", "revision"} {
		t.Run(change, func(t *testing.T) {
			x := newAuthenticatedTrialPolicyFixture(t)
			x.approve(t)
			issuer, auth := x.issuer(t, x.f.control.Verifier)
			a, err := auth.CapturePolicyAdmission(t.Context(), x.id, x.f.now())
			if err != nil {
				t.Fatal("capture authenticated current sources", err)
			}
			lock := func() error {
				tx, err := fixtureSigner.BeginTx(t.Context(), nil)
				if err != nil {
					t.Fatal(err)
				}
				defer tx.Rollback()
				return auth.LockPolicyAdmission(t.Context(), tx, a, x.f.now())
			}
			if err := lock(); err != nil {
				t.Fatal("current sources should pass", err)
			}
			// Both hashes must match the projection, not just the engine bytes.
			reader := auth.(*authenticatedTrialPolicyAuthority)
			original := reader.lockSources
			for _, field := range []string{"artifact", "candidate"} {
				reader.lockSources = func(ctx context.Context, tx *sql.Tx, admission LocalTrialConfigAdmission, at time.Time) (localTrialSourceDigests, error) {
					d, err := original(ctx, tx, admission, at)
					if field == "artifact" {
						d.artifact = identity.Hash([]byte("other artifact"))
					} else {
						d.candidate = configurationHash([]byte("other candidate"))
					}
					return d, err
				}
				if err := lock(); err == nil {
					t.Fatal("substituted digest accepted", field)
				}
			}
			reader.lockSources = original
			withdrawTrialCompilerInput(t, x, change)
			if err := lock(); err == nil {
				t.Fatal("withdrawn compiler input passed the transaction fence")
			}
			x.reject(t, issuer)
			x.check(t, 1, 1, 0)
		})
	}
}

func TestLocalTrialPolicySourcesRejectStaleReplay(t *testing.T) {
	x := newAuthenticatedTrialPolicyFixture(t)
	x.approve(t)
	// Keep every other admission check valid. Each invalid pairing must
	// fail construction, before attempting to decrypt a catalog source.
	auth := x.source(x.f.control.Verifier)
	reader := *x.f.n.authority.Sources
	foreign := reader
	foreign.DB = fixtureDevice
	for _, bad := range []*catalog.Store{nil, {}, {DB: reader.DB}, &foreign} {
		if got, err := NewAuthenticatedLocalTrialPolicyAuthority(auth, bad); err == nil || got != nil {
			t.Fatal("accepted an incomplete source reader or a different pool")
		}
	}
	checked, err := NewAuthenticatedLocalTrialPolicyAuthority(auth, &reader)
	if err != nil {
		t.Fatal("initialized publisher reader rejected", err)
	}
	reader = catalog.Store{}
	if _, err := checked.CapturePolicyAdmission(t.Context(), x.id, x.f.now()); err != nil {
		t.Fatal("changing the caller's store handle changed the bound reader", err)
	}
	issuer, _ := x.issuer(t, x.f.control.Verifier)
	first, err := issuer.Issue(t.Context(), x.id, x.f.now())
	if err != nil || first == "" {
		t.Fatal("first live issue", err)
	}
	x.check(t, 1, 1, 1)
	withdrawTrialCompilerInput(t, x, "preview")
	x.reject(t, issuer)
	cold, _ := x.issuer(t, x.f.control.Verifier)
	x.reject(t, cold)
	x.check(t, 1, 1, 1)
}
