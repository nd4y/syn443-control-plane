//go:build postgres

package deviceprovisioning

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
	"github.com/nd4y/syn443-control-plane/internal/supportreconnectstore"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
)

type reconnectAdmissionFixture struct {
	f *statusRuntimeAdmissionFixture
	a *SQLReconnectAdmission
}

func newReconnectAdmissionFixture(t *testing.T) reconnectAdmissionFixture {
	t.Helper()
	f := newStatusRuntimeAdmissionFixture(t)
	for _, schema := range []string{supportreconnectstore.Schema, reconnectAdmissionSchema, reconnectAdmissionRoles} {
		if _, err := fixtureOwner.Exec(schema); err != nil {
			t.Fatal("install disposable reconnect admission fixture", err)
		}
	}
	f.grant(t, supportstatus.ReconnectRequestGrant, f.n.target.Device, f.n.f.now.Add(time.Hour))
	a, err := NewReconnectAdmission(f.control.Store, func(context.Context) (int64, error) { return f.head.Load(), nil })
	if err != nil {
		t.Fatal(err)
	}
	return reconnectAdmissionFixture{f: f, a: a}
}

func (f reconnectAdmissionFixture) input(t *testing.T, requestID string, ttl int) (ReconnectAdmissionScope, []byte, []byte) {
	t.Helper()
	payload := supportstatus.ReconnectRequest{
		SchemaVersion: 1, Action: supportstatus.ReconnectAction, TargetDevice: f.f.n.target.Device, TTLSeconds: ttl,
	}
	body, token, proof := configurationCall(t, f.f.n, f.f.control, supportstatus.ReconnectRequestGrant, requestID, payload)
	now := f.f.n.f.now
	original := invitation.Receipt{
		Token: token, Proof: proof, URI: f.f.control.Origin + "/v1/control/action", Body: body, AcceptedAt: now.Unix(),
	}
	if _, err := identity.VerifyProof(proof, identity.ProofContext{
		Method: "POST", URI: original.URI, Token: token, BodyHash: identity.Hash(body), Now: now,
	}); err != nil {
		t.Fatal("synthetic body-bound original proof invalid", err)
	}
	var envelope invitation.Envelope
	if identity.DecodeConfiguration(body, &envelope) != nil {
		t.Fatal("synthetic original envelope invalid")
	}
	commandID, err := supportreconnectstore.CommandID(f.f.n.actor.ID, requestID)
	if err != nil {
		t.Fatal(err)
	}
	scope := ReconnectAdmissionScope{
		Actor: f.f.n.actor.ID, RequestID: requestID, TargetDevice: payload.TargetDevice,
		CommandID: commandID, PayloadHash: identity.Hash(envelope.Payload), TTLSeconds: ttl,
		AcceptedAtMs: now.Unix() * 1000, ObservedAtMs: now.UnixMilli(), UntilMs: now.Add(3 * time.Minute).UnixMilli(),
	}
	raw, err := json.Marshal(original)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(raw)
	return scope, f.a.store.Seal(raw, reconnectAdmissionAAD(commandID)), []byte(envelope.Payload)
}

func (f reconnectAdmissionFixture) admit(t *testing.T, scope ReconnectAdmissionScope, sealed []byte) supportstatus.Metadata {
	t.Helper()
	tx, err := fixtureControl.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	view, err := f.a.Request(t.Context(), tx, scope, sealed)
	if err != nil {
		t.Fatal("restricted reconnect admission", err)
	}
	// The real operator performs its mandatory audit between these calls.
	if err = f.a.RevalidateOriginal(t.Context(), tx, scope, f.f.n.f.now.Add(time.Second)); err != nil {
		t.Fatal("revalidate staged reconnect admission", err)
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	return view
}

func (f reconnectAdmissionFixture) denied(t *testing.T, db *sql.DB, scope ReconnectAdmissionScope, sealed []byte, want error) {
	t.Helper()
	tx, err := db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err = f.a.Request(t.Context(), tx, scope, sealed); !errors.Is(err, want) {
		t.Fatal("wrong closed admission outcome", err)
	}
}

func TestSupportReconnectRestrictedAdmissionKeepsFirstSealedProofAndPendingSlot(t *testing.T) {
	f := newReconnectAdmissionFixture(t)
	id := identity.Hash([]byte("synthetic first restricted reconnect"))
	scope, encrypted, payload := f.input(t, id, 300)
	first := f.admit(t, scope, encrypted)
	retryScope, retrySeal, _ := f.input(t, id, 300)
	if bytes.Equal(retrySeal, encrypted) || f.admit(t, retryScope, retrySeal) != first {
		t.Fatal("exact retry changed original admission or reused ciphertext")
	}
	rebound, seal, _ := f.input(t, id, 301)
	f.denied(t, fixtureControl, rebound, seal, enrollment.ErrConflict)
	other, seal, _ := f.input(t, identity.Hash([]byte("synthetic second restricted reconnect")), 300)
	f.denied(t, fixtureControl, other, seal, enrollment.ErrConflict)

	var storedInput, storedCommand, storedSeal []byte
	var requestHash, sealedHash string
	var incarnation, accepted, until int64
	if err := fixtureOwner.QueryRow(`SELECT c.input,c.command,c.request_hash,c.request_grant_incarnation,p.receipt,a.receipt_hash,a.admitted_at_ms,a.admission_until_ms
	 FROM managed_support_reconnect_commands c JOIN managed_support_reconnect_admissions a ON a.command_id=c.id
	 JOIN managed_support_reconnect_admission_proofs p ON p.command_id=c.id WHERE c.id=$1`, scope.CommandID).
		Scan(&storedInput, &storedCommand, &requestHash, &incarnation, &storedSeal, &sealedHash, &accepted, &until); err != nil {
		t.Fatal(err)
	}
	command, err := supportstatus.DecodeReconnectCommand(storedCommand)
	if err != nil {
		t.Fatal("SQL generated an invalid typed command", err)
	}
	canonical, err := supportstatus.ReconnectRequestHash(command)
	if err != nil || canonical != requestHash || !bytes.Equal(storedInput, payload) || !bytes.Equal(storedSeal, encrypted) ||
		sealedHash != identity.Hash(encrypted) || incarnation < 1 || accepted != scope.AcceptedAtMs || until != scope.UntilMs ||
		command.RequestedAtMs != first.RequestedAtMs || command.ExpiresAtMs != first.ExpiresAtMs || command.TargetDevice != scope.TargetDevice {
		t.Fatal("original encrypted lineage or canonical immutable command changed", err)
	}
}

func TestSupportReconnectRestrictedAdmissionDeniesForeignRolePurposeAndRegrant(t *testing.T) {
	f := newReconnectAdmissionFixture(t)
	scope, sealed, payload := f.input(t, identity.Hash([]byte("synthetic reconnect revocation")), 120)
	f.denied(t, fixtureOwner, scope, sealed, enrollment.ErrDenied)
	f.denied(t, fixtureDevice, scope, sealed, enrollment.ErrDenied)
	raw, err := f.a.store.Open(sealed, reconnectAdmissionAAD(scope.CommandID))
	if err != nil {
		t.Fatal(err)
	}
	f.denied(t, fixtureControl, scope, f.a.store.Seal(raw, supportStatusAdmissionAAD(scope.CommandID)), enrollment.ErrDenied)
	clear(raw)
	for name, db := range map[string]*sql.DB{"identity": fixtureDevice, "publisher": fixtureSigner, "source": fixtureSourceWorker} {
		t.Run(name, func(t *testing.T) {
			if _, err := db.Exec(`SELECT * FROM public.managed_support_reconnect_admit($1,$2,$3,$4,120,$5,$6,$7,$8,7,$9)`,
				scope.Actor, scope.RequestID, scope.TargetDevice, scope.PayloadHash, scope.AcceptedAtMs,
				scope.UntilMs, sealed, payload, scope.ObservedAtMs); err == nil {
				t.Fatal("non-control runtime has reconnect admission execution")
			}
		})
	}
	f.admit(t, scope, sealed)
	var exposed bool
	if err := fixtureControl.QueryRow(`SELECT has_any_column_privilege(current_user,'public.managed_support_reconnect_admissions','SELECT,INSERT,UPDATE')
	 OR has_table_privilege(current_user,'public.managed_support_reconnect_admissions','DELETE')
	 OR has_any_column_privilege(current_user,'public.managed_support_reconnect_admission_proofs','SELECT,INSERT,UPDATE')
	 OR has_table_privilege(current_user,'public.managed_support_reconnect_admission_proofs','DELETE')
	 OR has_function_privilege(current_user,'public.managed_support_reconnect_admission_authority(text,text,bigint,bigint)','EXECUTE')`).
		Scan(&exposed); err != nil || exposed {
		t.Fatal("restricted role can read/write proof or directly call private authority", err)
	}
	if _, err := fixtureOwner.Exec(`DELETE FROM catalog_acl
	 WHERE actor=$1 AND target_id=$2 AND action='support.reconnect.suggest' AND target_kind='device'`,
		scope.Actor, scope.TargetDevice); err != nil {
		t.Fatal(err)
	}
	f.f.grant(t, supportstatus.ReconnectRequestGrant, scope.TargetDevice, f.f.n.f.now.Add(time.Hour))
	f.denied(t, fixtureControl, scope, sealed, enrollment.ErrDenied)
}

func TestSupportReconnectRestrictedAdmissionRollsBackOnFinalExternalEpoch(t *testing.T) {
	f := newReconnectAdmissionFixture(t)
	scope, sealed, _ := f.input(t, identity.Hash([]byte("synthetic reconnect final epoch")), 180)
	tx, err := fixtureControl.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := f.a.Request(t.Context(), tx, scope, sealed); err != nil {
		t.Fatal(err)
	}
	f.f.head.Store(8)
	if err := f.a.RevalidateOriginal(t.Context(), tx, scope, f.f.n.f.now.Add(time.Second)); !errors.Is(err, enrollment.ErrDenied) {
		t.Fatal("changed external epoch kept staged command", err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := fixtureOwner.QueryRow(`SELECT (SELECT count(*) FROM managed_support_reconnect_commands WHERE id=$1)
	 + (SELECT count(*) FROM managed_support_reconnect_admissions WHERE command_id=$1)
	 + (SELECT count(*) FROM managed_support_reconnect_admission_proofs WHERE command_id=$1)`, scope.CommandID).Scan(&count); err != nil || count != 0 {
		t.Fatal("final authority denial left reconnect command/proof", err)
	}
}

func TestSupportReconnectRestrictedAdmissionProofRemovalPreservesExactRetry(t *testing.T) {
	f := newReconnectAdmissionFixture(t)
	id := identity.Hash([]byte("synthetic reconnect removable original proof"))
	scope, protected, _ := f.input(t, id, 300)
	first := f.admit(t, scope, protected)
	const query = `SELECT command,request_hash,requested_by,request_id,input_hash,receipt_hash,
	  request_grant_incarnation,admitted_at_ms,admission_until_ms,receipt
	 FROM public.managed_support_reconnect_config_candidates($1,$2)`
	var commandBytes, original []byte
	var requestHash, actor, requestID, inputHash, receiptHash string
	var incarnation, admitted, until int64
	if err := fixtureSigner.QueryRow(query, 7, first.RequestedAtMs).Scan(&commandBytes, &requestHash,
		&actor, &requestID, &inputHash, &receiptHash, &incarnation, &admitted, &until, &original); err != nil {
		t.Fatal("restricted CONFIG could not read bounded original candidate", err)
	}
	command, err := supportstatus.DecodeReconnectCommand(commandBytes)
	digest, hashErr := supportstatus.ReconnectRequestHash(command)
	if err != nil || hashErr != nil || digest != requestHash || command.CommandID != scope.CommandID ||
		actor != scope.Actor || requestID != scope.RequestID || inputHash != scope.PayloadHash ||
		incarnation < 1 || admitted != scope.AcceptedAtMs || until != scope.UntilMs ||
		receiptHash != identity.Hash(protected) || !bytes.Equal(original, protected) {
		t.Fatal("CONFIG candidate did not preserve immutable original lineage")
	}
	const candidates = `SELECT count(*) FROM public.managed_support_reconnect_config_candidates($1,$2)`
	for name, db := range map[string]*sql.DB{"control": fixtureControl, "identity": fixtureDevice, "source": fixtureSourceWorker} {
		t.Run(name, func(t *testing.T) {
			var n int
			if err := db.QueryRow(candidates, 7, first.RequestedAtMs).Scan(&n); err == nil {
				t.Fatal("unrelated role has restricted CONFIG candidate execution")
			}
		})
	}
	var direct bool
	if err := fixtureSigner.QueryRow(`SELECT has_any_column_privilege(current_user,'public.managed_support_reconnect_admissions','SELECT,INSERT,UPDATE')
	 OR has_any_column_privilege(current_user,'public.managed_support_reconnect_admission_proofs','SELECT,INSERT,UPDATE')
	 OR has_table_privilege(current_user,'public.managed_support_reconnect_admission_proofs','DELETE')`).Scan(&direct); err != nil || direct {
		t.Fatal("CONFIG gained direct admission privileges", err)
	}
	absent := func(db *sql.DB, epoch, at int64) {
		t.Helper()
		var n int
		if err := db.QueryRow(candidates, epoch, at).Scan(&n); err != nil || n != 0 {
			t.Fatal("wrong role, expired, stale or consumed candidate escaped its boundary", err)
		}
	}
	absent(fixtureOwner, 7, first.RequestedAtMs)
	absent(fixtureSigner, 8, first.RequestedAtMs)
	absent(fixtureSigner, 7, scope.UntilMs)
	if _, err := fixtureOwner.Exec(`UPDATE public.managed_support_reconnect_admission_proofs SET receipt=receipt WHERE command_id=$1`, scope.CommandID); err == nil {
		t.Fatal("original proof accepted an in-place update")
	}
	if _, err := fixtureOwner.Exec(`DELETE FROM public.managed_support_reconnect_admission_proofs WHERE command_id=$1`, scope.CommandID); err != nil {
		t.Fatal("remove only disposable original proof", err)
	}
	retryScope, retry, _ := f.input(t, id, 300)
	if f.admit(t, retryScope, retry) != first {
		t.Fatal("proof removal changed the exact committed retry")
	}
	absent(fixtureSigner, 7, first.RequestedAtMs)
	var savedHash string
	var savedUntil int64
	if err := fixtureOwner.QueryRow(`SELECT receipt_hash,admission_until_ms FROM public.managed_support_reconnect_admissions WHERE command_id=$1`,
		scope.CommandID).Scan(&savedHash, &savedUntil); err != nil || savedHash != receiptHash || savedUntil != until {
		t.Fatal("proof removal or exact retry changed original immutable metadata", err)
	}
}
