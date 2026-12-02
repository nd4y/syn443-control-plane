//go:build postgres

package deviceprovisioning

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusstore"
)

type statusGuardFunc func(context.Context, *sql.Tx, supportstatusstore.Check, time.Time) error

func (f statusGuardFunc) Revalidate(ctx context.Context, tx *sql.Tx, c supportstatusstore.Check, now time.Time) error {
	return f(ctx, tx, c, now)
}
func (f statusGuardFunc) PermitUntil(ctx context.Context, tx *sql.Tx, c supportstatusstore.Check, now time.Time) (int64, error) {
	var until int64
	err := tx.QueryRowContext(ctx, `SELECT LEAST(a.valid_until,acl.expires)*1000 FROM identity_accounts a JOIN identity_devices d ON d.owner=a.owner
	 JOIN catalog_acl acl ON acl.actor=$1 AND acl.action=$2 AND acl.target_kind='device' AND acl.target_id=d.id WHERE d.id=$3 FOR SHARE OF a,acl`, c.RequestedBy, supportstatus.RequestGrant, c.Command.TargetDevice).Scan(&until)
	return until, err
}

type statusStoreFixture struct {
	store                                   *supportstatusstore.Store
	guard                                   statusGuardFunc
	command                                 supportstatus.Command
	input                                   supportstatus.Request
	result                                  supportstatus.Result
	signed, approval, actor, request, owner string
	issuer                                  supportstatusstore.Issuer
	configKey                               *ecdsa.PrivateKey
	phone                                   *ecdsa.PrivateKey
	roots                                   map[string]*ecdsa.PublicKey
	now                                     time.Time
}

func statusWire(value any) []byte { raw, _ := json.Marshal(value); return raw }
func statusResultWire(value supportstatus.Result) []byte {
	return append([]byte(" \n"), statusWire(value)...)
}

func newStatusStoreFixture(t *testing.T, target ...string) *statusStoreFixture {
	t.Helper()
	device := "status-device-0001"
	if len(target) > 1 {
		t.Fatal("one fixture device required")
	}
	if len(target) == 1 {
		device = target[0]
	}
	base := newFixture(t)
	f := &statusStoreFixture{actor: identity.Hash([]byte(base.v.p.Issuer + "\x00" + base.v.p.Subject)), request: "status-request-0001", owner: base.owner, now: base.now, phone: base.phone}
	id, err := supportstatusstore.CommandID(f.actor, f.request)
	if err != nil {
		t.Fatal(err)
	}
	jkt, _ := identity.PublicJWK(&base.phone.PublicKey).Thumbprint()
	f.command = supportstatus.Command{SchemaVersion: 1, Action: supportstatus.Action, CommandID: id, TargetDevice: device, KeyThumbprint: jkt, AuthorizationBinding: identity.Hash([]byte(jkt + "\x00" + base.grant)), RequestedAtMs: f.now.UnixMilli(), ExpiresAtMs: f.now.Add(5 * time.Minute).UnixMilli()}
	f.input = supportstatus.Request{SchemaVersion: 1, Action: supportstatus.Action, TargetDevice: f.command.TargetDevice, TTLSeconds: 300}
	if _, err = fixtureOwner.Exec(`INSERT INTO identity_devices(id,owner,jkt,request_body,receipt,approved) VALUES($1,$2,$3,$4,$5,true)`, f.command.TargetDevice, base.owner, jkt, []byte("synthetic request"), []byte("synthetic receipt")); err != nil {
		t.Fatal(err)
	}
	// Session/epoch data is fixture-only. No new production source of authority is
	// introduced: the future adapter must obtain these under its real auth locks.
	if _, err = fixtureOwner.Exec(`CREATE TABLE support_status_fixture_authority(device text PRIMARY KEY REFERENCES identity_devices(id) ON DELETE CASCADE,security_epoch bigint NOT NULL,revocation_floor bigint NOT NULL,session_live boolean NOT NULL,session_key text NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, e := fixtureOwner.Exec(`DROP TABLE IF EXISTS support_status_fixture_authority`); e != nil {
			t.Error(e)
		}
	})
	if _, err = fixtureOwner.Exec(`INSERT INTO support_status_fixture_authority SELECT id,0,0,true,jkt FROM identity_devices WHERE id=$1`, device); err != nil {
		t.Fatal(err)
	}
	for _, action := range []string{supportstatus.RequestGrant, supportstatus.CancelGrant} {
		if _, err = fixtureOwner.Exec(`INSERT INTO catalog_acl(actor,action,target_kind,target_id,expires) VALUES($1,$2,'device',$3,$4)`, f.actor, action, f.command.TargetDevice, f.now.Add(time.Hour).Unix()); err != nil {
			t.Fatal(err)
		}
	}
	f.guard = func(ctx context.Context, tx *sql.Tx, check supportstatusstore.Check, at time.Time) error {
		// Match the existing device-session lock order before the store takes a
		// command lock. These are real PostgreSQL locks, not a pre-read decision.
		var locked string
		if tx.QueryRowContext(ctx, `SELECT owner FROM identity_accounts WHERE owner=(SELECT owner FROM identity_devices WHERE id=$1) FOR SHARE`, check.Command.TargetDevice).Scan(&locked) != nil {
			return supportstatusstore.ErrDenied
		}
		if tx.QueryRowContext(ctx, `SELECT id FROM identity_devices WHERE id=$1 FOR SHARE`, check.Command.TargetDevice).Scan(&locked) != nil {
			return supportstatusstore.ErrDenied
		}
		var key, sessionKey, grant, publicationGrant string
		var epoch, floor, revision, offline int64
		var session bool
		err := tx.QueryRowContext(ctx, `SELECT d.jkt,a.grant_hash,s.security_epoch,s.revocation_floor,s.session_live,d.revision,d.offline_until,d.publication_grant_hash,s.session_key
		 FROM identity_devices d JOIN identity_accounts a ON a.owner=d.owner JOIN support_status_fixture_authority s ON s.device=d.id
		 JOIN catalog_acl acl ON acl.actor=$1 AND acl.action=$2 AND acl.target_kind='device' AND acl.target_id=d.id
		 WHERE d.id=$3 AND d.active AND d.approved AND a.enabled AND a.valid_until>$4 AND acl.expires>$4 FOR SHARE OF d,a,s,acl`, check.RequestedBy, supportstatus.RequestGrant, check.Command.TargetDevice, at.Unix()).
			Scan(&key, &grant, &epoch, &floor, &session, &revision, &offline, &publicationGrant, &sessionKey)
		if err != nil || key != check.Command.KeyThumbprint || identity.Hash([]byte(key+"\x00"+grant)) != check.Command.AuthorizationBinding || epoch != check.Command.SecurityEpoch || floor != check.Command.RevocationFloor {
			return supportstatusstore.ErrDenied
		}
		if check.Result != nil && (!session || sessionKey != key || check.Result.Snapshot.EngineActive && (check.Result.Snapshot.PolicyRevision != revision || offline <= at.Unix() || publicationGrant != grant)) {
			return supportstatusstore.ErrDenied
		}
		if check.Action == supportstatus.CancelGrant {
			var unused string
			if tx.QueryRowContext(ctx, `SELECT actor FROM catalog_acl WHERE actor=$1 AND action=$2 AND target_kind='device' AND target_id=$3 AND expires>$4 FOR SHARE`, check.Actor, supportstatus.CancelGrant, check.Command.TargetDevice, at.Unix()).Scan(&unused) != nil {
				return supportstatusstore.ErrDenied
			}
		}
		return nil
	}
	f.store, err = supportstatusstore.New(fixtureOwner, f.guard)
	if err != nil {
		t.Fatal(err)
	}
	configKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	policyKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	approval, err := policy.IssueSupportStatusApproval(f.command, f.actor, "config-test", configKey, f.command.ExpiresAtMs, f.now)
	if err != nil {
		t.Fatal(err)
	}
	f.approval, f.configKey = approval, configKey
	f.roots = map[string]*ecdsa.PublicKey{"policy-test": &policyKey.PublicKey}
	f.issuer = supportstatusstore.Issuer{ConfigRoots: map[string]*ecdsa.PublicKey{"config-test": &configKey.PublicKey}, PolicyRoots: f.roots, PolicyKeyID: "policy-test", PolicyKey: policyKey}
	hash, _ := supportstatus.RequestHash(f.command)
	f.result = supportstatus.Result{SchemaVersion: 1, Action: supportstatus.Action, CommandID: id, RequestHash: hash, PermitHash: identity.Hash([]byte("synthetic not yet issued")), CapturedAfterMs: f.now.UnixMilli(), CapturedBeforeMs: f.now.UnixMilli(), Snapshot: supportstatus.Snapshot{Build: 1, Phase: "off", EngineKnown: true, Network: "none"}}
	return f
}
func (f *statusStoreFixture) create(t *testing.T) {
	f.createCommand(t)
	f.issue(t)
}
func (f *statusStoreFixture) createCommand(t *testing.T) {
	t.Helper()
	if _, _, err := f.store.Create(context.Background(), f.actor, f.request, statusWire(f.input), f.command, f.now); err != nil {
		t.Fatal(err)
	}
}
func (f *statusStoreFixture) issue(t *testing.T) supportstatusstore.IssuedPermit {
	t.Helper()
	issued, err := f.store.Issue(context.Background(), "status-issue-0001", f.command.CommandID, f.approval, f.issuer, f.now)
	if err != nil {
		t.Fatal(err)
	}
	f.signed = issued.Compact
	f.result.PermitHash = issued.Hash
	f.result.CapturedAfterMs, f.result.CapturedBeforeMs = issued.IssuedAtMs, issued.IssuedAtMs
	return issued
}
func (f *statusStoreFixture) accept(now time.Time) (supportstatus.Receipt, error) {
	if now.Equal(f.now) {
		now = time.Now()
	}
	return f.store.Accept(context.Background(), f.command.TargetDevice, "status-result-0001", f.command.CommandID, statusResultWire(f.result), f.roots, now)
}
func statusStored(t *testing.T, id string) (string, int) {
	t.Helper()
	var state string
	var count int
	if err := fixtureOwner.QueryRow(`SELECT state,(SELECT count(*) FROM managed_support_status_results WHERE command_id=$1) FROM managed_support_status_commands WHERE id=$1`, id).Scan(&state, &count); err != nil {
		t.Fatal(err)
	}
	return state, count
}

func TestSupportStatusStorageCreateAndResultIdempotence(t *testing.T) {
	f := newStatusStoreFixture(t)
	ctx := context.Background()
	type created struct {
		command supportstatus.Command
		receipt supportstatus.Receipt
		err     error
	}
	start := make(chan struct{})
	out := make(chan created, 2)
	for range 2 {
		go func() {
			<-start
			c, r, e := f.store.Create(ctx, f.actor, f.request, statusWire(f.input), f.command, f.now)
			out <- created{c, r, e}
		}()
	}
	close(start)
	a, b := <-out, <-out
	if a.err != nil || b.err != nil || a.command != f.command || a.command != b.command || a.receipt != b.receipt {
		t.Fatal("concurrent create changed immutable command/receipt")
	}
	candidate := f.command
	candidate.RequestedAtMs += 1000
	candidate.ExpiresAtMs += 1000
	if c, r, e := f.store.Create(ctx, f.actor, f.request, statusWire(f.input), candidate, f.now.Add(time.Second)); e != nil || c != f.command || r != a.receipt {
		t.Fatal("retry renewed command")
	}
	if _, _, e := f.store.Create(ctx, f.actor, f.request, append([]byte(" \n"), statusWire(f.input)...), f.command, f.now); !errors.Is(e, supportstatus.ErrConflict) {
		t.Fatal("reencoded body bypassed exact original authorization hash")
	}
	var originalHash string
	if e := fixtureOwner.QueryRow(`SELECT input_hash FROM managed_support_status_commands WHERE id=$1`, f.command.CommandID).Scan(&originalHash); e != nil || originalHash != identity.Hash(statusWire(f.input)) {
		t.Fatal("original raw request hash not preserved")
	}
	changed := f.input
	changed.TTLSeconds++
	candidate = f.command
	candidate.ExpiresAtMs += 1000
	if _, _, e := f.store.Create(ctx, f.actor, f.request, statusWire(changed), candidate, f.now); !errors.Is(e, supportstatus.ErrConflict) {
		t.Fatal("changed same-ID request was accepted")
	}
	f.issue(t)
	type accepted struct {
		receipt supportstatus.Receipt
		err     error
	}
	results := make(chan accepted, 2)
	start = make(chan struct{})
	for range 2 {
		go func() { <-start; r, e := f.accept(f.now); results <- accepted{r, e} }()
	}
	close(start)
	x, y := <-results, <-results
	if x.err != nil || y.err != nil || x.receipt != y.receipt || x.receipt.State != "completed" {
		t.Fatal("concurrent result was not exactly once")
	}
	if state, count := statusStored(t, f.command.CommandID); state != "completed" || count != 1 {
		t.Fatal("result cardinality")
	}
	originalResult := statusResultWire(f.result)
	var firstRaw []byte
	var firstHash, firstPermitHash string
	var firstAcceptedAt int64
	if e := fixtureOwner.QueryRow(`SELECT result,result_hash,permit_hash,accepted_at_ms FROM managed_support_status_results WHERE command_id=$1`, f.command.CommandID).
		Scan(&firstRaw, &firstHash, &firstPermitHash, &firstAcceptedAt); e != nil || !bytes.Equal(firstRaw, originalResult) || firstHash != x.receipt.ResultHash || firstPermitHash != f.result.PermitHash || firstAcceptedAt != x.receipt.AcceptedAtMs {
		t.Fatal("first accepted bytes or receipt metadata were not stored exactly")
	}
	reencoded := statusWire(f.result)
	decoded, e := supportstatus.DecodeResult(reencoded)
	reencodedHash, hashErr := supportstatus.ResultHash(decoded)
	if e != nil || hashErr != nil || bytes.Equal(firstRaw, reencoded) || reencodedHash != firstHash {
		t.Fatal("fixture must change bytes while preserving the canonical result hash")
	}
	var auditBefore, auditAfter int
	if e := fixtureOwner.QueryRow(`SELECT count(*) FROM catalog_audit WHERE before_hash=$1`, f.command.CommandID).Scan(&auditBefore); e != nil {
		t.Fatal(e)
	}
	for _, at := range []time.Time{time.Now(), f.now.Add(6 * time.Minute)} {
		if _, e := f.store.Accept(ctx, f.command.TargetDevice, "status-result-reencoded", f.command.CommandID, reencoded, f.roots, at); !errors.Is(e, supportstatus.ErrConflict) {
			t.Fatal("same canonical hash authorized different original result bytes")
		}
	}
	if e := fixtureOwner.QueryRow(`SELECT count(*) FROM catalog_audit WHERE before_hash=$1`, f.command.CommandID).Scan(&auditAfter); e != nil || auditAfter != auditBefore {
		t.Fatal("reencoded result conflict added an audit or mutation")
	}
	if r, e := f.store.Accept(ctx, f.command.TargetDevice, "status-result-0002", f.command.CommandID, firstRaw, f.roots, time.Now()); e != nil || r != x.receipt {
		t.Fatal("exact stored-byte retry changed original receipt")
	}
	if r, e := f.accept(f.now.Add(6 * time.Minute)); e != nil || r != x.receipt {
		t.Fatal("lost-ACK retry after TTL renewed/rejected receipt")
	}
	f.result.Snapshot.Network = "wifi"
	if _, e := f.accept(f.now); !errors.Is(e, supportstatus.ErrConflict) {
		t.Fatal("changed result replaced accepted bytes")
	}
	var acceptedAt int64
	var raw []byte
	var finalHash, finalPermitHash string
	if e := fixtureOwner.QueryRow(`SELECT accepted_at_ms,result,result_hash,permit_hash FROM managed_support_status_results WHERE command_id=$1`, f.command.CommandID).Scan(&acceptedAt, &raw, &finalHash, &finalPermitHash); e != nil {
		t.Fatal(e)
	}
	stored, e := supportstatus.DecodeResult(raw)
	if e != nil || stored.Snapshot.Network != "none" || acceptedAt != firstAcceptedAt || !bytes.Equal(raw, firstRaw) || finalHash != firstHash || finalPermitHash != firstPermitHash {
		t.Fatal("stored result/receipt changed")
	}
}

func TestSupportStatusStorageCancelAndExpirySerializeWithAcceptance(t *testing.T) {
	t.Run("cancel-versus-accept", func(t *testing.T) {
		f := newStatusStoreFixture(t)
		f.create(t)
		start := make(chan struct{})
		done := make(chan error, 2)
		go func() { <-start; _, e := f.accept(f.now); done <- e }()
		go func() {
			<-start
			_, e := f.store.Cancel(context.Background(), f.actor, "status-cancel-0001", f.command.CommandID, time.Now())
			done <- e
		}()
		close(start)
		a, b := <-done, <-done
		if (a == nil) == (b == nil) || a != nil && !errors.Is(a, supportstatus.ErrConflict) || b != nil && !errors.Is(b, supportstatus.ErrConflict) {
			t.Fatal("cancel/accept did not select exactly one terminal outcome")
		}
		state, count := statusStored(t, f.command.CommandID)
		if state == "completed" && count != 1 || state == "canceled" && count != 0 || state != "completed" && state != "canceled" {
			t.Fatal("inconsistent terminal result")
		}
	})
	t.Run("expiry-after-command-lock-wait", func(t *testing.T) {
		f := newStatusStoreFixture(t)
		f.create(t)
		ctx := context.Background()
		lock, e := fixtureOwner.BeginTx(ctx, nil)
		if e != nil {
			t.Fatal(e)
		}
		defer lock.Rollback()
		lockKey := "support-status/" + f.command.CommandID
		if _, e = lock.Exec(`SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, lockKey); e != nil {
			t.Fatal(e)
		}
		accepted := make(chan error, 1)
		go func() { _, e := f.accept(time.UnixMilli(f.command.ExpiresAtMs - 20)); accepted <- e }()
		waitStatusLock(t, lockKey)
		expired := make(chan error, 1)
		go func() {
			_, e := f.store.Expire(ctx, "status-expire-0001", f.command.CommandID, time.UnixMilli(f.command.ExpiresAtMs))
			expired <- e
		}()
		time.Sleep(25 * time.Millisecond)
		if e = lock.Commit(); e != nil {
			t.Fatal(e)
		}
		if e = <-accepted; !errors.Is(e, supportstatus.ErrConflict) {
			t.Fatal("first result survived expiry during lock wait")
		}
		if e = <-expired; e != nil {
			t.Fatal(e)
		}
		if state, count := statusStored(t, f.command.CommandID); state != "expired" || count != 0 {
			t.Fatal("expired command acquired a result")
		}
	})
}
func waitStatusLock(t *testing.T, key string) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		var waiting bool
		err := fixtureOwner.QueryRow(`SELECT EXISTS(SELECT 1 FROM pg_locks WHERE locktype='advisory' AND NOT granted
		 AND classid::bigint=((hashtextextended($1,0)>>32)&4294967295) AND objid::bigint=(hashtextextended($1,0)&4294967295))`, key).Scan(&waiting)
		if err != nil {
			t.Fatal(err)
		}
		if waiting {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("status transaction did not wait on actual PostgreSQL command lock")
}
func waitStatusAuthorityLock(t *testing.T, xid int64) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		var waiting bool
		if err := fixtureOwner.QueryRow(`SELECT EXISTS(SELECT 1 FROM pg_locks WHERE locktype='transactionid' AND NOT granted AND transactionid::text::bigint=$1)`, xid).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("status guard did not wait on actual PostgreSQL authority lock")
}

func TestSupportStatusStorageAuditFailureRollsBackEveryMutation(t *testing.T) {
	for _, operation := range []string{"create", "issue", "accept", "cancel", "expire"} {
		t.Run(operation, func(t *testing.T) {
			f := newStatusStoreFixture(t)
			if operation == "issue" {
				f.createCommand(t)
			} else if operation != "create" {
				f.create(t)
			}
			if _, e := fixtureOwner.Exec(`CREATE FUNCTION support_status_fixture_audit_fail() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN IF NEW.action LIKE 'support.status.%' THEN RAISE EXCEPTION 'synthetic required audit failure'; END IF; RETURN NEW; END$$;
		 CREATE TRIGGER support_status_fixture_audit_fail BEFORE INSERT ON catalog_audit FOR EACH ROW EXECUTE FUNCTION support_status_fixture_audit_fail()`); e != nil {
				t.Fatal(e)
			}
			t.Cleanup(func() {
				if _, e := fixtureOwner.Exec(`DROP TRIGGER IF EXISTS support_status_fixture_audit_fail ON catalog_audit;DROP FUNCTION IF EXISTS support_status_fixture_audit_fail()`); e != nil {
					t.Error(e)
				}
			})
			var err error
			switch operation {
			case "create":
				_, _, err = f.store.Create(context.Background(), f.actor, f.request, statusWire(f.input), f.command, f.now)
			case "accept":
				_, err = f.accept(f.now)
			case "issue":
				_, err = f.store.Issue(context.Background(), "status-issue-0001", f.command.CommandID, f.approval, f.issuer, f.now)
			case "cancel":
				_, err = f.store.Cancel(context.Background(), f.actor, "status-cancel-0001", f.command.CommandID, f.now)
			case "expire":
				_, err = f.store.Expire(context.Background(), "status-expire-0001", f.command.CommandID, time.UnixMilli(f.command.ExpiresAtMs))
			}
			if !errors.Is(err, supportstatusstore.ErrUnavailable) {
				t.Fatal("missing required audit did not fail mutation")
			}
			if operation == "issue" {
				var count int
				if e := fixtureOwner.QueryRow(`SELECT count(*) FROM managed_support_status_permits`).Scan(&count); e != nil || count != 0 {
					t.Fatal("failed issue persisted permit")
				}
			}
			if operation == "create" {
				var count int
				if e := fixtureOwner.QueryRow(`SELECT count(*) FROM managed_support_status_commands`).Scan(&count); e != nil || count != 0 {
					t.Fatal("failed create persisted")
				}
			} else {
				if state, count := statusStored(t, f.command.CommandID); state != "requested" || count != 0 {
					t.Fatal("audit failure left partial state/result")
				}
			}
		})
	}
}

func TestSupportStatusStorageRevalidatesLiveAuthorityInsideTransaction(t *testing.T) {
	t.Run("caller-buffer-reuse-cannot-change-accepted-bytes", func(t *testing.T) {
		f := newStatusStoreFixture(t)
		f.create(t)
		raw := statusResultWire(f.result)
		original := append([]byte(nil), raw...)
		guard := statusGuardFunc(func(ctx context.Context, tx *sql.Tx, c supportstatusstore.Check, at time.Time) error {
			raw[2] = '['
			return f.guard(ctx, tx, c, at)
		})
		store, err := supportstatusstore.New(fixtureOwner, guard)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = store.Accept(context.Background(), f.command.TargetDevice, "status-result-0001", f.command.CommandID, raw, f.roots, time.Now()); err != nil {
			t.Fatal(err)
		}
		var stored []byte
		if err = fixtureOwner.QueryRow(`SELECT result FROM managed_support_status_results WHERE command_id=$1`, f.command.CommandID).Scan(&stored); err != nil || !bytes.Equal(stored, original) {
			t.Fatal("caller mutation changed stored accepted bytes")
		}
	})
	t.Run("grant-rotation-during-authority-lock-wait", func(t *testing.T) {
		f := newStatusStoreFixture(t)
		f.create(t)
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
		go func() { _, e := f.accept(f.now); done <- e }()
		waitStatusAuthorityLock(t, xid)
		if _, err = lock.Exec(`UPDATE identity_accounts SET grant_hash=$1 WHERE owner=$2`, identity.Hash([]byte("synthetic rotated while waiting")), f.owner); err != nil {
			t.Fatal(err)
		}
		if err = lock.Commit(); err != nil {
			t.Fatal(err)
		}
		if err = <-done; !errors.Is(err, supportstatusstore.ErrDenied) {
			t.Fatal("authority survived concurrent grant rotation")
		}
		if state, count := statusStored(t, f.command.CommandID); state != "requested" || count != 0 {
			t.Fatal("rotated authority persisted result")
		}
	})
	for _, change := range []string{"grant", "key", "epoch", "floor", "session", "original-exact-grant", "active-without-policy"} {
		t.Run(change, func(t *testing.T) {
			f := newStatusStoreFixture(t)
			f.create(t)
			var err error
			switch change {
			case "grant":
				_, err = fixtureOwner.Exec(`UPDATE identity_accounts SET grant_hash=$1 WHERE owner=$2`, identity.Hash([]byte("synthetic changed grant")), f.owner)
			case "key":
				// Device identity is immutable. Present a different valid P-256 key
				// in the fixture's device-session context instead of mutating d.jkt.
				foreign, keyErr := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				if keyErr != nil {
					t.Fatal(keyErr)
				}
				thumb, keyErr := identity.PublicJWK(&foreign.PublicKey).Thumbprint()
				if keyErr != nil {
					t.Fatal(keyErr)
				}
				_, err = fixtureOwner.Exec(`UPDATE support_status_fixture_authority SET session_key=$1`, thumb)
			case "epoch":
				_, err = fixtureOwner.Exec(`UPDATE support_status_fixture_authority SET security_epoch=1`)
			case "floor":
				_, err = fixtureOwner.Exec(`UPDATE support_status_fixture_authority SET revocation_floor=1`)
			case "session":
				_, err = fixtureOwner.Exec(`UPDATE support_status_fixture_authority SET session_live=false`)
			case "original-exact-grant":
				_, err = fixtureOwner.Exec(`DELETE FROM catalog_acl WHERE actor=$1 AND action=$2`, f.actor, supportstatus.RequestGrant)
			case "active-without-policy":
				f.result.Snapshot.Phase = "online"
				f.result.Snapshot.EngineActive = true
				f.result.Snapshot.PolicyRevision = 1
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, err = f.accept(f.now); !errors.Is(err, supportstatusstore.ErrDenied) {
				t.Fatal("revoked/foreign authority accepted result")
			}
			if state, count := statusStored(t, f.command.CommandID); state != "requested" || count != 0 {
				t.Fatal("denial mutated command")
			}
			if change == "key" {
				var original string
				if err = fixtureOwner.QueryRow(`SELECT jkt FROM identity_devices WHERE id=$1`, f.command.TargetDevice).Scan(&original); err != nil || original != f.command.KeyThumbprint {
					t.Fatal("foreign-session rejection changed immutable device identity")
				}
			}
		})
	}
	t.Run("required-final-check-rolls-back-audit-and-result", func(t *testing.T) {
		f := newStatusStoreFixture(t)
		f.create(t)
		var calls atomic.Int32
		guard := statusGuardFunc(func(ctx context.Context, tx *sql.Tx, c supportstatusstore.Check, at time.Time) error {
			if calls.Add(1) == 3 {
				return supportstatusstore.ErrDenied
			}
			return f.guard(ctx, tx, c, at)
		})
		store, e := supportstatusstore.New(fixtureOwner, guard)
		if e != nil {
			t.Fatal(e)
		}
		f.store = store
		if _, e = f.accept(f.now); !errors.Is(e, supportstatusstore.ErrDenied) || calls.Load() != 3 {
			t.Fatal("final transactional guard not required")
		}
		if state, count := statusStored(t, f.command.CommandID); state != "requested" || count != 0 {
			t.Fatal("final denial persisted result")
		}
		var count int
		if e = fixtureOwner.QueryRow(`SELECT count(*) FROM catalog_audit WHERE action='support.status.result.accept'`).Scan(&count); e != nil || count != 0 {
			t.Fatal("rolled-back acceptance left audit")
		}
	})
	t.Run("untrusted-permit-and-absent-guard", func(t *testing.T) {
		f := newStatusStoreFixture(t)
		f.create(t)
		if _, e := supportstatusstore.New(fixtureOwner, nil); !errors.Is(e, supportstatusstore.ErrDenied) {
			t.Fatal("unguarded store")
		}
		f.roots = nil
		if _, e := f.accept(f.now); e == nil {
			t.Fatal("first result trusted an unverified permit")
		}
		if state, count := statusStored(t, f.command.CommandID); state != "requested" || count != 0 {
			t.Fatal("untrusted permit mutated storage")
		}
	})
}

func TestSupportStatusStorageOwnerUpgradeKeepsRuntimeRolesDenied(t *testing.T) {
	f := newStatusStoreFixture(t)
	f.create(t)
	for range 2 {
		if _, e := fixtureOwner.Exec(ConfigurationSchema + "\n" + ConfigurationRoles); e != nil {
			t.Fatal(e)
		}
	}
	if state, count := statusStored(t, f.command.CommandID); state != "requested" || count != 0 {
		t.Fatal("repeat upgrade changed stored command")
	}
	for name, db := range map[string]*sql.DB{"control": fixtureControl, "device": fixtureDevice, "publisher": fixtureSigner, "source": fixtureSourceWorker} {
		t.Run(name, func(t *testing.T) {
			var calls atomic.Int32
			guard := statusGuardFunc(func(context.Context, *sql.Tx, supportstatusstore.Check, time.Time) error { calls.Add(1); return nil })
			store, e := supportstatusstore.New(db, guard)
			if e != nil {
				t.Fatal(e)
			}
			if _, _, e = store.Create(context.Background(), f.actor, f.request, statusWire(f.input), f.command, f.now); !errors.Is(e, supportstatusstore.ErrDenied) || calls.Load() != 0 {
				t.Fatal("runtime role reached owner storage guard/mutator")
			}
			if _, e = store.Issue(context.Background(), "status-issue-runtime", f.command.CommandID, f.approval, f.issuer, f.now); !errors.Is(e, supportstatusstore.ErrDenied) || calls.Load() != 0 {
				t.Fatal("runtime role reached owner permit signing")
			}
			for _, table := range []string{"managed_support_status_commands", "managed_support_status_permits", "managed_support_status_results"} {
				var allowed bool
				if e = db.QueryRow(`SELECT has_table_privilege(current_user,$1,'SELECT,INSERT,UPDATE,DELETE') OR has_any_column_privilege(current_user,$1,'SELECT,INSERT,UPDATE,REFERENCES')`, table).Scan(&allowed); e != nil || allowed {
					t.Fatal("runtime table/column privilege")
				}
				if _, e = db.Exec(`SELECT * FROM ` + table); e == nil {
					t.Fatal("runtime read succeeded")
				}
			}
			for _, function := range []string{"managed_support_status_immutable()", "managed_support_status_consistent()"} {
				var allowed bool
				if e = db.QueryRow(`SELECT has_function_privilege(current_user,$1,'EXECUTE')`, function).Scan(&allowed); e != nil || allowed {
					t.Fatal("runtime function execute privilege")
				}
			}
		})
	}
	if _, e := fixtureOwner.Exec(`UPDATE managed_support_status_commands SET request_hash=$2 WHERE id=$1`, f.command.CommandID, strings.Repeat("A", 43)); e == nil {
		t.Fatal("SQL allowed immutable command overwrite")
	}
	if _, e := fixtureOwner.Exec(`UPDATE managed_support_status_permits SET permit_hash=$2 WHERE command_id=$1`, f.command.CommandID, strings.Repeat("A", 43)); e == nil {
		t.Fatal("SQL allowed immutable first permit overwrite")
	}
	if _, e := fixtureOwner.Exec(`DELETE FROM managed_support_status_permits WHERE command_id=$1`, f.command.CommandID); e == nil {
		t.Fatal("SQL allowed first permit removal/reissuance")
	}
	var signed []byte
	if e := fixtureOwner.QueryRow(`SELECT permit FROM managed_support_status_permits WHERE command_id=$1`, f.command.CommandID).Scan(&signed); e != nil || string(signed) != f.signed {
		t.Fatal("upgrade or denied SQL mutation changed first signed bytes")
	}
	if _, e := fixtureOwner.Exec(`UPDATE managed_support_status_commands SET state='completed' WHERE id=$1`, f.command.CommandID); e == nil {
		t.Fatal("SQL allowed completed state without atomic receipt")
	}
	if state, count := statusStored(t, f.command.CommandID); state != "requested" || count != 0 {
		t.Fatal("failed SQL invariants altered state")
	}
	if _, err := f.accept(f.now); err != nil {
		t.Fatal(err)
	}
	if _, err := fixtureOwner.Exec(`UPDATE managed_support_status_results SET result_hash=$2 WHERE command_id=$1`, f.command.CommandID, strings.Repeat("A", 43)); err == nil {
		t.Fatal("SQL allowed immutable accepted result overwrite")
	}
	if _, err := fixtureOwner.Exec(`DELETE FROM managed_support_status_results WHERE command_id=$1`, f.command.CommandID); err == nil {
		t.Fatal("SQL allowed orphaned completed receipt")
	}
	if state, count := statusStored(t, f.command.CommandID); state != "completed" || count != 1 {
		t.Fatal("failed SQL mutation changed accepted result")
	}
}
