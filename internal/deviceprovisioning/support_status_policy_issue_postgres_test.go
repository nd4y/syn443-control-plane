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
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
)

func policyIssueKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal("synthetic POLICY trust-domain key")
	}
	return key
}

// Requires the independently integrated CONFIG approval table and private
// admission-authority projection in ConfigurationSchema before this suite.
func policyIssueFixture(t *testing.T, approval func(*statusBoundFixture) (string, int64)) (*statusBoundFixture, *SupportStatusPolicyIssuer) {
	t.Helper()
	f := newStatusBoundFixture(t)
	f.createCommand(t)
	if !strings.Contains(ConfigurationSchema, SupportStatusPolicyIssueSchema) || !strings.Contains(ConfigurationRoles, SupportStatusPolicyIssueRoles) {
		t.Fatal("POLICY projections must be installed by the real migration")
	}
	compact, expires := f.approval, f.command.ExpiresAtMs
	if approval != nil {
		compact, expires = approval(f)
	}
	if _, err := fixtureOwner.Exec(`INSERT INTO managed_support_status_approvals(command_id,approval,expires_at_ms) VALUES($1,$2,$3)`,
		f.command.CommandID, []byte(compact), expires); err != nil {
		t.Fatal("seed independently signed synthetic CONFIG approval")
	}
	store, err := enrollment.NewStore(fixtureSigner, bytes.Repeat([]byte{81}, 32))
	if err != nil {
		t.Fatal("existing restricted POLICY store")
	}
	issuer, err := NewSupportStatusPolicyIssuer(store, f.epoch, f.issuer)
	if err != nil {
		t.Fatal("separate CONFIG and POLICY trusted keys")
	}
	return f, issuer
}

type policyIssueStored struct {
	approval, permit []byte
	approvalHash     string
	permitHash       string
	issued, expires  int64
}

func policyIssueRead(t *testing.T, f *statusBoundFixture) policyIssueStored {
	t.Helper()
	var row policyIssueStored
	if fixtureOwner.QueryRow(`SELECT approval,approval_hash,permit,permit_hash,issued_at_ms,expires_at_ms
	 FROM managed_support_status_permits WHERE command_id=$1`, f.command.CommandID).
		Scan(&row.approval, &row.approvalHash, &row.permit, &row.permitHash, &row.issued, &row.expires) != nil {
		t.Fatal("synthetic first permit readback")
	}
	return row
}

func policyIssueCounts(t *testing.T, permits, audits int) {
	t.Helper()
	var p, a int
	if fixtureOwner.QueryRow(`SELECT (SELECT count(*) FROM managed_support_status_permits),
	 (SELECT count(*) FROM catalog_audit WHERE action='support.status.permit.issue')`).Scan(&p, &a) != nil || p != permits || a != audits {
		t.Fatal("POLICY issuance retained missing, duplicate or partial effects")
	}
}

func TestSupportStatusPolicyIssuePersistsFirstBytesAndExactReplayWithoutRenewal(t *testing.T) {
	f, issuer := policyIssueFixture(t, nil)
	if created, err := issuer.RunOnce(t.Context(), f.now); err != nil || !created {
		t.Fatal("restricted POLICY did not issue a verified CONFIG approval")
	}
	first := policyIssueRead(t, f)
	permit, err := policy.VerifySupportStatusPermit(string(first.permit), f.command, f.issuer.PolicyRoots, time.UnixMilli(first.issued))
	if err != nil || permit.IssuedAtMs != first.issued || permit.ExpiresAtMs != first.expires || first.expires > f.command.ExpiresAtMs ||
		string(first.approval) != f.approval || first.approvalHash != identity.Hash(first.approval) || first.permitHash != identity.Hash(first.permit) {
		t.Fatal("stored POLICY signature or first immutable CONFIG bytes changed")
	}
	policyIssueCounts(t, 1, 1)
	issuer.issuer.PolicyKey = nil
	if created, err := issuer.RunOnce(t.Context(), time.UnixMilli(first.issued).Add(time.Second)); err != nil || created {
		t.Fatal("a completed worker retry required a key or reissued the first permit")
	}
	requestHash, _ := supportstatus.RequestHash(f.command)
	retry := time.UnixMilli(first.issued).Add(time.Second)
	var created bool
	if err = fixtureSigner.QueryRow(`SELECT public.managed_support_status_policy_finish($1,$2,$3,$4,$5,$6,$7,$8)`,
		f.command.CommandID, f.head.Load(), retry.UnixMilli(), requestHash, first.approvalHash, first.permit, first.issued, first.expires).Scan(&created); err != nil || created {
		t.Fatal("exact SQL replay changed first issuance")
	}
	changed := append(bytes.Clone(first.permit), 'x')
	if err = fixtureSigner.QueryRow(`SELECT public.managed_support_status_policy_finish($1,$2,$3,$4,$5,$6,$7,$8)`,
		f.command.CommandID, f.head.Load(), retry.UnixMilli(), requestHash, first.approvalHash, changed, first.issued, first.expires).Scan(&created); err == nil {
		t.Fatal("changed bytes replaced the first signed permit")
	}
	after := policyIssueRead(t, f)
	if !bytes.Equal(first.permit, after.permit) || first.issued != after.issued || first.expires != after.expires {
		t.Fatal("replay renewed the signature or lifetime")
	}
	policyIssueCounts(t, 1, 1)
	second := maintenanceSibling(t, f.statusStoreFixture, "policy-next")
	second.createCommand(t)
	if _, err = fixtureOwner.Exec(`INSERT INTO managed_support_status_approvals(command_id,approval,expires_at_ms) VALUES($1,$2,$3)`,
		second.command.CommandID, []byte(second.approval), second.command.ExpiresAtMs); err != nil {
		t.Fatal("synthetic later CONFIG approval")
	}
	issuer.issuer.PolicyKey = f.issuer.PolicyKey
	if created, err = issuer.RunOnce(t.Context(), retry.Add(time.Second)); err != nil || !created {
		t.Fatal("already issued command starved the next eligible approval")
	}
	policyIssueCounts(t, 2, 2)
	if err = fixtureSigner.QueryRow(`SELECT public.managed_support_status_policy_finish($1,$2,$3,$4,$5,$6,$7,$8)`,
		f.command.CommandID, f.head.Load(), first.expires, requestHash, first.approvalHash, first.permit, first.issued, first.expires).Scan(&created); err == nil {
		t.Fatal("exact expiry retry treated the old permit as current authority")
	}
	policyIssueCounts(t, 2, 2)
}

func TestSupportStatusPolicyIssueRejectsForeignExpiredOrReboundConfigApprovals(t *testing.T) {
	for _, kind := range []string{"wrong-config-key", "foreign-actor", "foreign-command", "wrong-domain", "metadata-expiry", "stale-approval", "expired-approval"} {
		t.Run(kind, func(t *testing.T) {
			f, issuer := policyIssueFixture(t, func(f *statusBoundFixture) (string, int64) {
				c, actor, signer, expires := f.command, f.actor, f.configKey, f.command.ExpiresAtMs
				switch kind {
				case "wrong-config-key":
					signer = policyIssueKey(t)
				case "foreign-actor":
					actor = identity.Hash([]byte("synthetic foreign POLICY requester"))
				case "foreign-command":
					c.TargetDevice = identity.Hash([]byte("synthetic foreign POLICY target"))
				case "metadata-expiry", "expired-approval":
					expires = f.now.Add(30 * time.Second).UnixMilli()
				}
				compact, err := policy.IssueSupportStatusApproval(c, actor, "config-test", signer, expires, f.now)
				if err != nil {
					t.Fatal("synthetic rejected CONFIG approval")
				}
				if kind == "wrong-domain" {
					compact, err = policy.IssueSupportStatusPermit(f.command, f.actor, f.approval, f.issuer.ConfigRoots,
						f.issuer.PolicyKeyID, f.issuer.PolicyKey, expires, f.now)
					if err != nil {
						t.Fatal("synthetic different signed domain")
					}
				}
				if kind == "metadata-expiry" {
					expires = f.command.ExpiresAtMs
				}
				return compact, expires
			})
			at := f.now
			if kind == "stale-approval" {
				at = at.Add(181 * time.Second)
			}
			if kind == "expired-approval" {
				at = at.Add(30 * time.Second)
			}
			if created, _ := issuer.RunOnce(t.Context(), at); created {
				t.Fatal("foreign, expired or altered approval became a permit")
			}
			policyIssueCounts(t, 0, 0)
		})
	}
	// A POLICY key cannot become its own CONFIG approval trust root.
	f, issuer := policyIssueFixture(t, nil)
	keys := f.issuer
	keys.ConfigRoots = keys.PolicyRoots
	if value, err := NewSupportStatusPolicyIssuer(issuer.store, f.epoch, keys); value != nil || !errors.Is(err, enrollment.ErrDenied) {
		t.Fatal("shared CONFIG/POLICY signing authority accepted")
	}
}

func TestSupportStatusPolicyIssueRechecksExternalHeadAndOriginalGrantThroughCommit(t *testing.T) {
	for _, kind := range []string{"missing-head", "foreign-head", "head-before-finish", "head-after-audit", "revoked", "regranted", "command-expired", "canceled"} {
		t.Run(kind, func(t *testing.T) {
			f, issuer := policyIssueFixture(t, nil)
			at := f.now
			switch kind {
			case "missing-head":
				f.unavailable.Store(true)
			case "foreign-head":
				f.head.Add(1)
			case "head-before-finish", "head-after-audit":
				var calls atomic.Int32
				limit := int32(2)
				if kind == "head-after-audit" {
					limit = 3
				}
				issuer.head = func(context.Context) (int64, error) {
					if calls.Add(1) >= limit {
						return 8, nil
					}
					return 7, nil
				}
			case "revoked", "regranted":
				if _, err := fixtureOwner.Exec(`DELETE FROM catalog_acl WHERE actor=$1 AND action='support.status.request' AND target_kind='device' AND target_id=$2`, f.actor, f.command.TargetDevice); err != nil {
					t.Fatal("synthetic original grant revocation")
				}
				if kind == "regranted" {
					if _, err := fixtureOwner.Exec(`INSERT INTO catalog_acl(actor,action,target_kind,target_id,expires) VALUES($1,'support.status.request','device',$2,$3)`,
						f.actor, f.command.TargetDevice, f.now.Add(time.Hour).Unix()); err != nil {
						t.Fatal("synthetic new grant incarnation")
					}
				}
			case "command-expired":
				at = time.UnixMilli(f.command.ExpiresAtMs)
			case "canceled":
				if _, err := f.store.Cancel(t.Context(), f.actor, "policy-cancel-original", f.command.CommandID, f.now); err != nil {
					t.Fatal("synthetic cancellation before POLICY issuance")
				}
			}
			if created, _ := issuer.RunOnce(t.Context(), at); created {
				t.Fatal("lost head, command or original authority produced a permit")
			}
			policyIssueCounts(t, 0, 0)
		})
	}
}

func TestSupportStatusPolicyIssueSerializesWorkersAndRollsBackRequiredAudit(t *testing.T) {
	t.Run("concurrent-first-writer", func(t *testing.T) {
		f, issuer := policyIssueFixture(t, nil)
		type outcome struct {
			created bool
			err     error
		}
		start, done := make(chan struct{}), make(chan outcome, 2)
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		for range 2 {
			go func() { <-start; created, err := issuer.RunOnce(ctx, f.now); done <- outcome{created, err} }()
		}
		close(start)
		created := 0
		for range 2 {
			select {
			case result := <-done:
				if result.err != nil {
					t.Fatal("concurrent bounded POLICY worker failed")
				}
				if result.created {
					created++
				}
			case <-ctx.Done():
				t.Fatal("concurrent POLICY workers exceeded their deadline")
			}
		}
		if created != 1 {
			t.Fatal("concurrent workers did not preserve one first signature")
		}
		policyIssueCounts(t, 1, 1)
	})
	t.Run("audit-required", func(t *testing.T) {
		f, issuer := policyIssueFixture(t, nil)
		if _, err := fixtureOwner.Exec(`CREATE FUNCTION status_policy_fixture_audit_fail() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN
		 IF NEW.action='support.status.permit.issue' THEN RAISE EXCEPTION 'synthetic required audit failure'; END IF;RETURN NEW;END$$;
		 CREATE TRIGGER status_policy_fixture_audit_fail BEFORE INSERT ON catalog_audit FOR EACH ROW EXECUTE FUNCTION status_policy_fixture_audit_fail()`); err != nil {
			t.Fatal("synthetic POLICY audit failure")
		}
		t.Cleanup(func() {
			if _, err := fixtureOwner.Exec(`DROP TRIGGER IF EXISTS status_policy_fixture_audit_fail ON catalog_audit;DROP FUNCTION IF EXISTS status_policy_fixture_audit_fail()`); err != nil {
				t.Error("synthetic POLICY audit fixture cleanup")
			}
		})
		if created, err := issuer.RunOnce(t.Context(), f.now); created || err == nil {
			t.Fatal("missing required audit left a first permit")
		}
		policyIssueCounts(t, 0, 0)
	})
}

func TestSupportStatusPolicyIssueKeepsOwnerAndOtherRuntimeRolesOutsideItsProjections(t *testing.T) {
	f, issuer := policyIssueFixture(t, nil)
	if value, err := NewSupportStatusPolicyIssuer(nil, f.epoch, f.issuer); value != nil || !errors.Is(err, enrollment.ErrDenied) {
		t.Fatal("missing POLICY store accepted")
	}
	if value, err := NewSupportStatusPolicyIssuer(issuer.store, nil, f.issuer); value != nil || !errors.Is(err, enrollment.ErrDenied) {
		t.Fatal("missing independent external head accepted")
	}
	var absent *SupportStatusPolicyIssuer
	if created, err := absent.RunOnce(t.Context(), f.now); created || !errors.Is(err, enrollment.ErrDenied) {
		t.Fatal("absent issuer ran")
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if created, err := issuer.RunOnce(canceled, f.now); created || err == nil {
		t.Fatal("canceled POLICY job claimed a permit")
	}
	for _, db := range []*sql.DB{fixtureOwner, fixtureControl, fixtureDevice, fixtureSourceWorker} {
		store, err := enrollment.NewStore(db, bytes.Repeat([]byte{82}, 32))
		if err != nil {
			t.Fatal("synthetic foreign-role store")
		}
		foreign, err := NewSupportStatusPolicyIssuer(store, f.epoch, f.issuer)
		if err != nil {
			t.Fatal("synthetic foreign-role construction")
		}
		if created, err := foreign.RunOnce(t.Context(), f.now); created || !errors.Is(err, enrollment.ErrDenied) {
			t.Fatal("owner or foreign runtime role reached POLICY issuance")
		}
		var raw []byte
		if db.QueryRow(`SELECT command FROM public.managed_support_status_policy_candidate($1,$2)`, f.head.Load(), f.now.UnixMilli()).Scan(&raw) == nil {
			t.Fatal("foreign session invoked the publisher-only projection")
		}
	}
	for _, table := range []string{"managed_support_status_commands", "managed_support_status_approvals", "managed_support_status_permits", "managed_support_status_results"} {
		var allowed bool
		if fixtureSigner.QueryRow(`SELECT has_table_privilege(current_user,$1,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
		 OR has_any_column_privilege(current_user,$1,'SELECT,INSERT,UPDATE,REFERENCES')`, table).Scan(&allowed) != nil || allowed {
			t.Fatal("POLICY acquired direct private table privileges")
		}
	}
	if supportStatusPolicyIssueRole(t.Context(), issuer.store.DB) != nil {
		t.Fatal("closed publisher EXECUTE grants are not independently usable")
	}
	policyIssueCounts(t, 0, 0)
}
