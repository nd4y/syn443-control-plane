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
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/nd4y/syn443-control-plane/internal/supportreconnectstore"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
)

type reconnectPolicyFixture struct {
	reconnectConfigFixture
	worker *SupportReconnectPolicyIssuer
	view   ReconnectOperatorMetadata
	at     time.Time
}

func newReconnectPolicyFixture(t *testing.T) reconnectPolicyFixture {
	t.Helper()
	config := newReconnectConfigFixture(t)
	for _, migration := range []string{reconnectPolicySchema, reconnectPolicyRoles} {
		if _, err := fixtureOwner.Exec(migration); err != nil {
			t.Fatal("disposable POLICY migration", err)
		}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	worker, err := NewSupportReconnectPolicyIssuer(config.publisher.Store, config.head, supportreconnectstore.Issuer{
		ConfigRoots: config.publisher.Roots, PolicyKeyID: "synthetic-policy", PolicyKey: key,
		PolicyRoots: map[string]*ecdsa.PublicKey{"synthetic-policy": &key.PublicKey},
	})
	if err != nil {
		t.Fatal(err)
	}
	view := config.request(t)
	return reconnectPolicyFixture{config, worker, view, config.afterAdmission(view)}
}

func (f reconnectPolicyFixture) approve(t *testing.T) {
	t.Helper()
	if err := f.publisher.runSupportReconnectApproval(t.Context(), f.at, f.head); err != nil {
		t.Fatal("verified first CONFIG approval", err)
	}
	reconnectWorkerCounts(t, f.view.CommandID, reconnectConfigCounts{approvals: 1, audits: 1, lineage: 1})
}

func (f reconnectPolicyFixture) expect(t *testing.T, permits, audits int) {
	t.Helper()
	var p, a int
	if err := fixtureOwner.QueryRow(`SELECT
	 (SELECT count(*) FROM managed_support_reconnect_permits WHERE command_id=$1),
	 (SELECT count(*) FROM catalog_audit WHERE action='support.reconnect.permit.issue' AND request_id=$1)`,
		f.view.CommandID).Scan(&p, &a); err != nil || p != permits || a != audits {
		t.Fatal("unexpected permit or audit count", p, a, err)
	}
}

func TestSupportReconnectPolicyWorkerIssuesOnceAndKeepsExactRetry(t *testing.T) {
	f := newReconnectPolicyFixture(t)
	if done, err := f.worker.RunOnce(t.Context(), f.at); done || err != nil {
		t.Fatal("unapproved request became a POLICY candidate", err)
	}
	f.approve(t)
	now := f.at.Add(time.Second)
	if done, err := f.worker.RunOnce(t.Context(), now); err != nil || !done {
		t.Fatal("restricted POLICY step did not issue first permit", err)
	}
	var commandRaw, approval, permit []byte
	var requestHash, approvalHash, permitHash, auditActor, owner string
	var issued, expires, configExpires int64
	if err := fixtureOwner.QueryRow(`SELECT c.command,c.request_hash,p.approval,p.approval_hash,p.permit,p.permit_hash,
	  p.issued_at_ms,p.expires_at_ms,a.expires_at_ms,l.service_actor,current_user
	 FROM managed_support_reconnect_commands c JOIN managed_support_reconnect_permits p ON p.command_id=c.id
	 JOIN managed_support_reconnect_approvals a ON a.command_id=c.id AND a.approval=p.approval
	 JOIN catalog_audit l ON l.request_id=c.id AND l.target=c.device AND l.actor='' AND l.before_hash=c.id
	  AND l.after_hash=p.permit_hash AND l.action='support.reconnect.permit.issue' AND l.outcome='allowed'
	 WHERE c.id=$1`, f.view.CommandID).Scan(&commandRaw, &requestHash, &approval, &approvalHash, &permit, &permitHash,
		&issued, &expires, &configExpires, &auditActor, &owner); err != nil {
		t.Fatal("read disposable issued permit", err)
	}
	command, err := supportstatus.DecodeReconnectCommand(commandRaw)
	if err != nil {
		t.Fatal(err)
	}
	live := supportstatus.ReconnectBinding{
		TargetDevice: command.TargetDevice, KeyThumbprint: command.KeyThumbprint, AuthorizationBinding: command.AuthorizationBinding,
		SecurityEpoch: command.SecurityEpoch, RevocationFloor: command.RevocationFloor, UntilMs: configExpires,
	}
	claims, err := policy.VerifySupportReconnectPermit(string(permit), command, live, f.worker.issuer.PolicyRoots, time.UnixMilli(issued))
	if err != nil || claims.RequestHash != requestHash || identity.Hash(approval) != approvalHash ||
		identity.Hash(permit) != permitHash || claims.ExpiresAtMs != expires || claims.IssuedAtMs != issued || expires > configExpires || auditActor != owner {
		t.Fatal("issued permit or mandatory audit is not bound to first CONFIG approval", err)
	}
	retry := time.UnixMilli(issued).Add(time.Second)
	if issuedAgain, err := f.worker.RunOnce(t.Context(), retry); issuedAgain || err != nil {
		t.Fatal("worker retried signing an already issued command", err)
	}
	const finish = `SELECT public.managed_support_reconnect_policy_finish($1,$2,$3,$4,$5,$6,$7,$8)`
	args := []any{f.view.CommandID, command.SecurityEpoch, retry.UnixMilli(), requestHash, approvalHash, permit, issued, expires}
	var changed bool
	if err := fixtureSigner.QueryRow(finish, args...).Scan(&changed); err != nil || changed {
		t.Fatal("exact immutable SQL retry was rejected or rewrote the permit", err)
	}
	args[5] = append(bytes.Clone(permit), byte('A'))
	if err := fixtureSigner.QueryRow(finish, args...).Scan(&changed); err == nil {
		t.Fatal("changed permit bytes replaced the first permit")
	}
	var again []byte
	if err := fixtureOwner.QueryRow(`SELECT permit FROM managed_support_reconnect_permits WHERE command_id=$1`, f.view.CommandID).
		Scan(&again); err != nil || !bytes.Equal(again, permit) {
		t.Fatal("first issued permit changed", err)
	}
	f.expect(t, 1, 1)
}

func TestSupportReconnectPolicyWorkerRejectsWrongAuthorities(t *testing.T) {
	f := newReconnectPolicyFixture(t)
	f.approve(t)
	now := f.at.Add(time.Second)
	reused := f.worker.issuer
	reused.ConfigRoots = map[string]*ecdsa.PublicKey{"synthetic-unsafe-config": &reused.PolicyKey.PublicKey}
	if unsafe, err := NewSupportReconnectPolicyIssuer(f.publisher.Store, f.head, reused); unsafe != nil || !errors.Is(err, enrollment.ErrDenied) {
		t.Fatal("POLICY accepted the same key as CONFIG")
	}
	untrustedConfig := *f.worker
	foreignKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	untrustedConfig.issuer.ConfigRoots = map[string]*ecdsa.PublicKey{f.publisher.KeyID: &foreignKey.PublicKey}
	if done, err := untrustedConfig.RunOnce(t.Context(), now); done || !errors.Is(err, enrollment.ErrDenied) {
		t.Fatal("untrusted CONFIG signature produced a permit", err)
	}
	f.f.head.Store(8)
	if done, err := f.worker.RunOnce(t.Context(), now); done || !errors.Is(err, enrollment.ErrDenied) {
		t.Fatal("wrong external epoch produced a permit", err)
	}
	f.f.head.Store(7)
	if _, err := fixtureOwner.Exec(`DELETE FROM catalog_acl WHERE actor=$1 AND action=$2 AND target_kind='device' AND target_id=$3`,
		f.f.n.actor.ID, supportstatus.ReconnectRequestGrant, f.view.TargetDevice); err != nil {
		t.Fatal(err)
	}
	f.f.grant(t, supportstatus.ReconnectRequestGrant, f.view.TargetDevice, now.Add(time.Hour))
	if done, err := f.worker.RunOnce(t.Context(), now); done || err != nil {
		t.Fatal("existing approval was adopted by a replacement original grant", err)
	}
	f.expect(t, 0, 0)
}

func TestSupportReconnectPolicyWorkerSerializesConcurrentFirstIssue(t *testing.T) {
	f := newReconnectPolicyFixture(t)
	f.approve(t)
	first := *f.worker
	held, release := make(chan struct{}), make(chan struct{})
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	samples := 0
	first.head = func(ctx context.Context) (int64, error) {
		samples++
		if samples == 2 {
			close(held)
			select {
			case <-release:
			case <-ctx.Done():
				return 0, ctx.Err()
			}
		}
		return f.head(ctx)
	}
	type result struct {
		done bool
		err  error
	}
	out := make(chan result, 1)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	now := f.at.Add(time.Second)
	go func() {
		done, err := first.RunOnce(ctx, now)
		out <- result{done, err}
	}()
	select {
	case <-held:
	case <-ctx.Done():
		t.Fatal("first signer did not reach a held command")
	}
	if done, err := f.worker.RunOnce(ctx, now); done || err != nil {
		t.Fatal("another signer did not defer the same held command", err)
	}
	close(release)
	if got := <-out; !got.done || got.err != nil {
		t.Fatal("first signer did not settle", got.err)
	}
	f.expect(t, 1, 1)
}

func TestSupportReconnectPolicyWorkerAuditAndEpochFences(t *testing.T) {
	for _, failure := range []struct {
		label  string
		sample int
		rows   int
		err    error
	}{{"audit", 0, 0, enrollment.ErrUnavailable}, {"precommit", 3, 0, enrollment.ErrDenied}, {"postcommit", 4, 1, enrollment.ErrUnavailable}} {
		t.Run(failure.label, func(t *testing.T) {
			f := newReconnectPolicyFixture(t)
			f.approve(t)
			if failure.sample == 0 {
				if _, err := fixtureOwner.Exec(`CREATE FUNCTION reconnect_policy_fixture_audit_fail() RETURNS trigger LANGUAGE plpgsql AS $$
				 BEGIN IF NEW.action='support.reconnect.permit.issue' THEN RAISE EXCEPTION 'synthetic POLICY audit failure'; END IF; RETURN NEW; END$$;
				 CREATE TRIGGER reconnect_policy_fixture_audit_fail BEFORE INSERT ON catalog_audit
				 FOR EACH ROW EXECUTE FUNCTION reconnect_policy_fixture_audit_fail()`); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					if _, err := fixtureOwner.Exec(`DROP TRIGGER IF EXISTS reconnect_policy_fixture_audit_fail ON catalog_audit;
					 DROP FUNCTION IF EXISTS reconnect_policy_fixture_audit_fail()`); err != nil {
						t.Error(err)
					}
				})
			} else {
				samples := 0
				f.worker.head = func(ctx context.Context) (int64, error) {
					samples++
					if samples == failure.sample {
						return 8, nil
					}
					return f.head(ctx)
				}
			}
			if done, err := f.worker.RunOnce(t.Context(), f.at.Add(time.Second)); done || !errors.Is(err, failure.err) {
				t.Fatal("abort or uncertain commit produced a successful reply", err)
			}
			f.expect(t, failure.rows, failure.rows)
		})
	}
}

func TestSupportReconnectPolicyWorkerRolesHaveClosedProjections(t *testing.T) {
	f := newReconnectPolicyFixture(t)
	f.approve(t)
	const candidate = `SELECT count(*) FROM public.managed_support_reconnect_policy_candidate($1,$2)`
	for name, db := range map[string]*sql.DB{"owner": fixtureOwner, "device": fixtureDevice, "source": fixtureSourceWorker, "control": fixtureControl} {
		t.Run(name, func(t *testing.T) {
			var count int
			if err := db.QueryRow(candidate, 7, f.at.Add(time.Second).UnixMilli()).Scan(&count); err == nil {
				t.Fatal("foreign role could invoke POLICY projection")
			}
		})
	}
	var unsafe bool
	if err := fixtureSigner.QueryRow(`SELECT has_function_privilege(current_user,'public.managed_support_reconnect_policy_scope(text,bigint,bigint)','EXECUTE')
	 OR has_any_column_privilege(current_user,'public.managed_support_reconnect_permits','SELECT,INSERT,UPDATE')
	 OR has_any_column_privilege(current_user,'public.managed_support_reconnect_approvals','SELECT,INSERT,UPDATE')`).
		Scan(&unsafe); err != nil || unsafe {
		t.Fatal("POLICY runtime has broad direct privileges", err)
	}
	f.expect(t, 0, 0)
}
