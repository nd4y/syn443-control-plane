//go:build postgres

package deviceprovisioning

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusstore"
)

type statusRuntimeAdmissionFixture struct {
	supportOperatorTestFixture
	admission *SQLSupportStatusAdmission
	head      atomic.Int64
}

func newStatusRuntimeAdmissionFixture(t *testing.T) *statusRuntimeAdmissionFixture {
	t.Helper()
	f := &statusRuntimeAdmissionFixture{supportOperatorTestFixture: newSupportOperatorTestFixture(t)}
	if _, err := fixtureOwner.Exec(`TRUNCATE managed_support_status_epoch`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := fixtureOwner.Exec(`TRUNCATE managed_support_status_epoch`); err != nil {
			t.Error(err)
		}
	})
	f.head.Store(7)
	supportStatusAuthorityEpoch(t, fixtureOwner, 7)
	f.grant(t, supportstatus.RequestGrant, f.n.target.Device, f.n.f.now.Add(time.Hour))
	var err error
	f.admission, err = NewSupportStatusAdmission(f.control.Store, func(context.Context) (int64, error) { return f.head.Load(), nil })
	if err != nil {
		t.Fatal(err)
	}
	f.control.SupportStatus = f.admission
	return f
}

func (f *statusRuntimeAdmissionFixture) input(t *testing.T) (SupportStatusOperatorScope, []byte) {
	t.Helper()
	raw, token, proof := configurationCall(t, f.n, f.control, supportstatus.RequestGrant, f.createID, f.request(300))
	original := invitation.Receipt{Token: token, Proof: proof, URI: f.control.Origin + "/v1/control/action", Body: raw, AcceptedAt: f.n.f.now.Unix()}
	actor, envelope, until, err := verifyConfigurationReceipt(t.Context(), f.n.f.v, original, f.control.Origin, f.control.AssuranceACR, f.n.f.now)
	if err != nil {
		t.Fatal(err)
	}
	id, err := supportstatusstore.CommandID(actor, envelope.RequestID)
	if err != nil {
		t.Fatal(err)
	}
	scope := SupportStatusOperatorScope{Actor: actor, RequestID: envelope.RequestID, Grant: supportstatus.RequestGrant,
		TargetDevice: f.n.target.Device, CommandID: id, TTLSeconds: 300, PayloadHash: identity.Hash(envelope.Payload),
		UntilMs: until * 1000, AcceptedAtMs: original.AcceptedAt * 1000, ObservedAtMs: f.n.f.now.UnixMilli()}
	encoded, err := json.Marshal(original)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(encoded)
	return scope, f.control.Store.Seal(encoded, supportStatusAdmissionAAD(id))
}

func statusAdmissionCounts(t *testing.T) (int, int, int) {
	t.Helper()
	var commands, admissions, audits int
	if err := fixtureOwner.QueryRow(`SELECT (SELECT count(*) FROM managed_support_status_commands),
	 (SELECT count(*) FROM managed_support_status_admissions),(SELECT count(*) FROM catalog_audit WHERE action='support.status.request' AND outcome='allowed')`).Scan(&commands, &admissions, &audits); err != nil {
		t.Fatal(err)
	}
	return commands, admissions, audits
}

func TestSupportStatusRuntimeAdmissionPersistsExactEncryptedOriginal(t *testing.T) {
	f := newStatusRuntimeAdmissionFixture(t)
	created, sent := f.call(t, supportstatus.RequestGrant, f.createID, f.request(300), http.StatusOK)
	var view supportstatus.Metadata
	var fields map[string]json.RawMessage
	if identity.Decode(created, &view, true) != nil || json.Unmarshal(created, &fields) != nil || len(fields) != 6 || view.State != "requested" {
		t.Fatal("runtime admission did not return only closed metadata")
	}
	var rawCommand, sealed []byte
	var requester, payloadHash, commandHash, receiptHash string
	var incarnation, accepted, until int64
	if err := fixtureOwner.QueryRow(`SELECT c.command,c.requested_by,c.request_hash,c.request_grant_incarnation,
	 a.payload_hash,a.admitted_at_ms,a.admission_until_ms,a.receipt_hash,p.receipt
	 FROM managed_support_status_commands c JOIN managed_support_status_admissions a ON a.command_id=c.id
	 JOIN managed_support_status_admission_proofs p ON p.command_id=a.command_id WHERE c.id=$1`, view.CommandID).
		Scan(&rawCommand, &requester, &commandHash, &incarnation, &payloadHash, &accepted, &until, &receiptHash, &sealed); err != nil {
		t.Fatal(err)
	}
	command, err := supportstatus.DecodeCommand(rawCommand)
	if err != nil {
		t.Fatal("SQL command failed closed Go decoding")
	}
	hash, err := supportstatus.RequestHash(command)
	if err != nil || hash != commandHash || receiptHash != identity.Hash(sealed) || requester != f.n.actor.ID || incarnation < 1 || accepted != f.n.f.now.Unix()*1000 ||
		command.RequestedAtMs < accepted || command.RequestedAtMs >= until || until > accepted+180000 {
		t.Fatal("persisted command/actor/time/incarnation differs from original admission")
	}
	opened, err := f.control.Store.Open(sealed, supportStatusAdmissionAAD(view.CommandID))
	if err != nil || bytes.Equal(opened, sealed) {
		t.Fatal("original receipt was not stored as authenticated ciphertext")
	}
	defer clear(opened)
	var original invitation.Receipt
	if identity.DecodeConfiguration(opened, &original) != nil || !bytes.Equal(original.Body, sent) {
		t.Fatal("first encrypted original body did not survive exact readback")
	}
	actor, envelope, _, err := verifyConfigurationReceipt(t.Context(), f.n.f.v, original, f.control.Origin, f.control.AssuranceACR, f.n.f.now)
	if err != nil || actor != requester || identity.Hash(envelope.Payload) != payloadHash {
		t.Fatal("stored candidate is not independently CONFIG-verifiable")
	}
	repeated, _ := f.call(t, supportstatus.RequestGrant, f.createID, f.request(300), http.StatusOK)
	if !bytes.Equal(created, repeated) {
		t.Fatal("exact retry renewed metadata")
	}
	var after []byte
	var afterAccepted, afterUntil int64
	if err = fixtureOwner.QueryRow(`SELECT p.receipt,a.admitted_at_ms,a.admission_until_ms FROM managed_support_status_admissions a
	 JOIN managed_support_status_admission_proofs p ON p.command_id=a.command_id WHERE a.command_id=$1`, view.CommandID).
		Scan(&after, &afterAccepted, &afterUntil); err != nil || !bytes.Equal(after, sealed) || afterAccepted != accepted || afterUntil != until {
		t.Fatal("fresh retry proof replaced original encrypted admission")
	}
	f.call(t, supportstatus.RequestGrant, f.createID, f.request(301), http.StatusConflict)
	// A map's ASCII-sorted member order differs from the first Request struct's
	// encoding and survives json.Marshal's whitespace compaction.
	f.call(t, supportstatus.RequestGrant, f.createID, map[string]any{"schemaVersion": 1, "action": supportstatus.Action,
		"targetDevice": f.n.target.Device, "ttlSeconds": 300}, http.StatusConflict)
	if commands, admissions, audits := statusAdmissionCounts(t); commands != 1 || admissions != 1 || audits != 2 {
		t.Fatal("conflict or retry changed admitted cardinality/allowed audit")
	}
	// Terminal retries expose the same metadata without a result hash lookup.
	if _, err = fixtureOwner.Exec(`UPDATE managed_support_status_commands SET state='canceled' WHERE id=$1`, view.CommandID); err != nil {
		t.Fatal(err)
	}
	terminal, _ := f.call(t, supportstatus.RequestGrant, f.createID, f.request(300), http.StatusOK)
	var canceled supportstatus.Metadata
	if identity.Decode(terminal, &canceled, true) != nil || canceled.State != "canceled" || canceled.RequestedAtMs != view.RequestedAtMs || canceled.ExpiresAtMs != view.ExpiresAtMs {
		t.Fatal("terminal retry replaced original times or disclosed a result")
	}
}

func TestSupportStatusRuntimeAdmissionRevokedEpochAndHistoricalDeny(t *testing.T) {
	for _, change := range []string{"regrant", "epoch-mismatch", "missing-epoch", "inactive-device", "short-authority", "missing-binding-field"} {
		t.Run(change, func(t *testing.T) {
			f := newStatusRuntimeAdmissionFixture(t)
			if change == "regrant" {
				f.call(t, supportstatus.RequestGrant, f.createID, f.request(300), http.StatusOK)
				if _, err := fixtureOwner.Exec(`DELETE FROM catalog_acl WHERE actor=$1 AND action=$2 AND target_id=$3`, f.n.actor.ID, supportstatus.RequestGrant, f.n.target.Device); err != nil {
					t.Fatal(err)
				}
				f.grant(t, supportstatus.RequestGrant, f.n.target.Device, f.n.f.now.Add(time.Hour))
			} else if change == "epoch-mismatch" {
				f.head.Store(8)
			} else if change == "missing-epoch" {
				if _, err := fixtureOwner.Exec(`TRUNCATE managed_support_status_epoch`); err != nil {
					t.Fatal(err)
				}
			} else if change == "inactive-device" {
				if _, err := fixtureOwner.Exec(`UPDATE identity_devices SET active=false WHERE id=$1`, f.n.target.Device); err != nil {
					t.Fatal(err)
				}
			} else if change == "short-authority" {
				if _, err := fixtureOwner.Exec(`UPDATE catalog_acl SET expires=$4 WHERE actor=$1 AND action=$2 AND target_id=$3`, f.n.actor.ID, supportstatus.RequestGrant, f.n.target.Device, f.n.f.now.Add(59*time.Second).Unix()); err != nil {
					t.Fatal(err)
				}
			} else {
				// Owner fixture creates malformed historical bytes without bypassing
				// a trigger or granting the runtime role direct table writes.
				scope, sealed := f.input(t)
				var incarnation int64
				if err := fixtureOwner.QueryRow(`SELECT incarnation FROM managed_support_status_grant_incarnations WHERE actor=$1 AND action=$2 AND target_id=$3`, scope.Actor, scope.Grant, scope.TargetDevice).Scan(&incarnation); err != nil {
					t.Fatal(err)
				}
				if _, err := fixtureOwner.Exec(`INSERT INTO managed_support_status_commands(id,device,requested_by,request_id,input_hash,request_hash,command,requested_at_ms,expires_at_ms,state,request_grant_incarnation)
				 VALUES($1,$2,$3,$4,$5,$5,'{}',$6::bigint,$6::bigint+300000,'requested',$7)`, scope.CommandID, scope.TargetDevice, scope.Actor, scope.RequestID, scope.PayloadHash, scope.ObservedAtMs, incarnation); err != nil {
					t.Fatal(err)
				}
				if _, err := fixtureOwner.Exec(`INSERT INTO managed_support_status_admissions(command_id,payload_hash,admitted_at_ms,admission_until_ms,receipt_hash) VALUES($1,$2,$3,$4,$5)`, scope.CommandID, scope.PayloadHash, scope.AcceptedAtMs, scope.UntilMs, identity.Hash(sealed)); err != nil {
					t.Fatal(err)
				}
			}
			beforeCommands, beforeAdmissions, beforeAudits := statusAdmissionCounts(t)
			f.call(t, supportstatus.RequestGrant, f.createID, f.request(300), http.StatusForbidden)
			if commands, admissions, audits := statusAdmissionCounts(t); commands != beforeCommands || admissions != beforeAdmissions || audits != beforeAudits {
				t.Fatal("denied authority adopted, rewrote or admitted a command")
			}
		})
	}
}

func TestSupportStatusRuntimeAdmissionRolesRawAndOversizeFailClosed(t *testing.T) {
	f := newStatusRuntimeAdmissionFixture(t)
	scope, sealed := f.input(t)
	if _, err := NewSupportStatusAdmission(f.control.Store, nil); !errors.Is(err, enrollment.ErrDenied) {
		t.Fatal("runtime admission accepted missing independent epoch")
	}
	for _, change := range []string{"plaintext", "wrong-aad", "oversize", "wrong-payload-hash", "wrong-target", "wrong-accepted-time"} {
		t.Run(change, func(t *testing.T) {
			s, input := scope, sealed
			switch change {
			case "plaintext":
				input = bytes.Repeat([]byte("synthetic raw receipt"), 8)
			case "wrong-aad":
				input = f.control.Store.Seal([]byte("synthetic other admission"), "wrong-admission-aad")
			case "oversize":
				input = make([]byte, maxSupportStatusAdmissionBytes+1)
			case "wrong-payload-hash":
				s.PayloadHash = identity.Hash([]byte("synthetic other payload"))
			case "wrong-target":
				s.TargetDevice = "synthetic-other-device"
			case "wrong-accepted-time":
				s.AcceptedAtMs -= 1000
			}
			tx, err := fixtureControl.Begin()
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			if _, err = f.admission.Request(t.Context(), tx, s, input); !errors.Is(err, enrollment.ErrDenied) {
				t.Fatal("untrusted/unbounded raw input reached SQL admission", err)
			}
		})
	}
	for name, db := range map[string]*sql.DB{"control": fixtureControl, "device": fixtureDevice, "publisher": fixtureSigner, "source": fixtureSourceWorker} {
		t.Run(name, func(t *testing.T) {
			var allowed bool
			if err := db.QueryRow(`SELECT has_table_privilege(current_user,'managed_support_status_admissions','SELECT,INSERT,UPDATE,DELETE') OR has_any_column_privilege(current_user,'managed_support_status_admissions','SELECT,INSERT,UPDATE,REFERENCES')`).Scan(&allowed); err != nil || allowed {
				t.Fatal("admission table or column privilege was exposed")
			}
			if _, err := db.Exec(`SELECT receipt FROM managed_support_status_admission_proofs`); err == nil {
				t.Fatal("runtime read raw encrypted candidate")
			}
			if _, err := db.Exec(`INSERT INTO managed_support_status_admissions(command_id,payload_hash,admitted_at_ms,admission_until_ms,receipt_hash) VALUES($1,$2,$3,$4,$5)`, scope.CommandID, scope.PayloadHash, scope.AcceptedAtMs, scope.UntilMs, identity.Hash(sealed)); err == nil {
				t.Fatal("runtime wrote admission table directly")
			}
			if _, err := db.Exec(`SELECT * FROM managed_support_status_admission_authority($1,$2,7,$3)`, scope.Actor, scope.TargetDevice, scope.ObservedAtMs); err == nil {
				t.Fatal("runtime called private authority reader")
			}
			if name != "control" {
				if _, err := db.Exec(`SELECT * FROM managed_support_status_admit($1,$2,$3,$4,300,$5,$6,$7,7,$8)`, scope.Actor, scope.RequestID, scope.TargetDevice, scope.PayloadHash, scope.AcceptedAtMs, scope.UntilMs, sealed, scope.ObservedAtMs); err == nil {
					t.Fatal("non-control role executed admission definer")
				}
				if _, err := db.Exec(`SELECT managed_support_status_admission_revalidate($1,$2,$3,$4,300,7,$5)`, scope.Actor, scope.RequestID, scope.TargetDevice, scope.PayloadHash, scope.ObservedAtMs); err == nil {
					t.Fatal("non-control role revalidated admission")
				}
			}
		})
	}
	t.Run("owner-transaction-is-not-a-runtime-fallback", func(t *testing.T) {
		tx, err := fixtureOwner.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		if _, err = f.admission.Request(t.Context(), tx, scope, sealed); !errors.Is(err, enrollment.ErrDenied) {
			t.Fatal("runtime backend accepted an owner transaction")
		}
	})
	t.Run("raw-sql-arguments-remain-bounded", func(t *testing.T) {
		if _, err := fixtureControl.Exec(`SELECT * FROM managed_support_status_admit($1,$2,$3,$4,300,$5,$6,$7,7,$8)`, scope.Actor, scope.RequestID, scope.TargetDevice, scope.PayloadHash, scope.AcceptedAtMs, scope.UntilMs, []byte("raw"), scope.ObservedAtMs); err == nil {
			t.Fatal("SQL accepted receipt outside ciphertext size bounds")
		}
	})
	if commands, admissions, audits := statusAdmissionCounts(t); commands != 0 || admissions != 0 || audits != 0 {
		t.Fatal("role/raw denial left staged data")
	}
}

func TestSupportStatusRuntimeAdmissionAuditAndFinalHeadRollbackStagedData(t *testing.T) {
	t.Run("operator-required-audit-failure", func(t *testing.T) {
		f := newStatusRuntimeAdmissionFixture(t)
		if _, err := fixtureOwner.Exec(`CREATE FUNCTION support_status_admission_audit_fail() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN IF NEW.action='support.status.request' THEN RAISE EXCEPTION 'synthetic admission audit failure'; END IF; RETURN NEW; END$$;
		 CREATE TRIGGER support_status_admission_audit_fail BEFORE INSERT ON catalog_audit FOR EACH ROW EXECUTE FUNCTION support_status_admission_audit_fail()`); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if _, err := fixtureOwner.Exec(`DROP TRIGGER IF EXISTS support_status_admission_audit_fail ON catalog_audit;DROP FUNCTION IF EXISTS support_status_admission_audit_fail()`); err != nil {
				t.Error(err)
			}
		})
		f.call(t, supportstatus.RequestGrant, f.createID, f.request(300), http.StatusServiceUnavailable)
		if commands, admissions, audits := statusAdmissionCounts(t); commands != 0 || admissions != 0 || audits != 0 {
			t.Fatal("required audit failure committed staged command/proof")
		}
	})
	t.Run("head-rotates-after-real-staging", func(t *testing.T) {
		f := newStatusRuntimeAdmissionFixture(t)
		scope, sealed := f.input(t)
		tx, err := fixtureControl.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		if _, err = f.admission.Request(t.Context(), tx, scope, sealed); err != nil {
			t.Fatal(err)
		}
		if commands, admissions, _ := statusAdmissionCounts(t); commands != 0 || admissions != 0 {
			t.Fatal("staged admission escaped caller transaction before audit")
		}
		f.head.Store(8)
		err = f.control.finishSupportStatusOperator(t.Context(), tx, scope, func() time.Time { return f.n.f.now.Add(time.Second) }, scope.UntilMs, "allowed", nil)
		if !errors.Is(err, enrollment.ErrDenied) {
			t.Fatal("external head rotation survived final admission check", err)
		}
		if err = tx.Rollback(); err != nil {
			t.Fatal(err)
		}
		if commands, admissions, audits := statusAdmissionCounts(t); commands != 0 || admissions != 0 || audits != 0 {
			t.Fatal("failed final head check retained staged proof/audit")
		}
	})
}

func TestSupportStatusOperatorCommittedRequestLateReplyRemainsRetryable(t *testing.T) {
	f := newStatusRuntimeAdmissionFixture(t)
	scope, sealed := f.input(t)
	tx, err := fixtureControl.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	first, err := f.admission.Request(t.Context(), tx, scope, sealed)
	if err != nil {
		t.Fatal(err)
	}
	// Advance only when another real connection can observe this audit. This
	// fences the clock at actual commit, without sleeps or a callback-count mock.
	current := func() time.Time {
		var committed int
		if err := fixtureOwner.QueryRow(`SELECT count(*) FROM catalog_audit WHERE action=$1 AND request_id=$2 AND outcome='allowed'`, scope.Grant, scope.RequestID).Scan(&committed); err != nil {
			t.Fatal(err)
		}
		if committed > 0 {
			return time.UnixMilli(scope.UntilMs)
		}
		return f.n.f.now.Add(time.Second)
	}
	err = f.control.finishSupportStatusOperator(t.Context(), tx, scope, current, scope.UntilMs, "allowed", nil)
	if !errors.Is(err, enrollment.ErrUnavailable) {
		t.Fatal("committed request was reported as revoked or disclosed late", err)
	}
	if commands, admissions, audits := statusAdmissionCounts(t); commands != 1 || admissions != 1 || audits != 1 {
		t.Fatal("ambiguous late reply lost its committed admission/audit")
	}
	// Normal authenticated HTTP retry retains the operation ID and reads only
	// original metadata. Existing catalog mapping makes unavailable opaque503.
	retry, _ := f.call(t, supportstatus.RequestGrant, f.createID, f.request(300), http.StatusOK)
	var metadata supportstatus.Metadata
	if identity.Decode(retry, &metadata, true) != nil || metadata != first {
		t.Fatal("stable request retry did not recover the original metadata")
	}
}
