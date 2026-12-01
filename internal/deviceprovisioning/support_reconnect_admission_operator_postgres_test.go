//go:build postgres

package deviceprovisioning

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/nd4y/syn443-control-plane/internal/supportreconnectstore"
	"github.com/nd4y/syn443-control-plane/internal/supportstatus"
)

func TestSupportReconnectRestrictedOperatorRoundTrip(t *testing.T) {
	f := newReconnectAdmissionFixture(t)
	control := f.f.control
	request := reconnectOperatorTestRequest(f.f.supportOperatorTestFixture)
	operation := identity.Hash([]byte("synthetic reconnect restricted HTTP round trip"))
	raw, token, proof := configurationCall(t, f.f.n, control, supportstatus.ReconnectRequestGrant, operation, request)
	backend, err := NewSupportReconnectOperator(control.Store, func(context.Context) (int64, error) {
		return f.f.head.Load(), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	f.f.call(t, supportstatus.ReconnectRequestGrant, operation, request, http.StatusForbidden)
	control.SupportReconnect = backend
	first := invokeRawReconnectOperator(t, f.f.supportOperatorTestFixture, raw, token, proof, http.StatusOK)
	invokeRawReconnectOperator(t, f.f.supportOperatorTestFixture, raw, token, proof, http.StatusForbidden)
	retry, _ := f.f.call(t, supportstatus.ReconnectRequestGrant, operation, request, http.StatusOK)
	changing := request
	changing.TTLSeconds++
	f.f.call(t, supportstatus.ReconnectRequestGrant, operation, changing, http.StatusConflict)
	f.f.call(t, supportstatus.ReconnectRequestGrant, identity.Hash([]byte("synthetic other reconnect slot")), request, http.StatusConflict)

	id, err := supportreconnectstore.CommandID(f.f.n.actor.ID, operation)
	var view ReconnectOperatorMetadata
	var fields map[string]json.RawMessage
	if err != nil || identity.Decode(first, &view, true) != nil || json.Unmarshal(first, &fields) != nil ||
		len(fields) != 7 || !bytes.Equal(first, retry) || view.Action != supportstatus.ReconnectAction ||
		view.CommandID != id || view.TargetDevice != request.TargetDevice || view.State != "requested" ||
		view.ExpiresAtMs-view.RequestedAtMs != int64(request.TTLSeconds)*1000 {
		t.Fatal("wrong closed restricted metadata, command correlation or retry")
	}
	var encrypted []byte
	var inputHash string
	if err := fixtureOwner.QueryRow(`SELECT proof.receipt, admission.input_hash FROM public.managed_support_reconnect_admissions admission
	 JOIN public.managed_support_reconnect_admission_proofs proof ON proof.command_id=admission.command_id WHERE admission.command_id=$1`, id).
		Scan(&encrypted, &inputHash); err != nil {
		t.Fatal("read disposable original admission", err)
	}
	cleartext, err := control.Store.Open(encrypted, supportReconnectAdmissionAAD(id))
	defer clear(cleartext)
	var original invitation.Receipt
	if err != nil || identity.DecodeConfiguration(cleartext, &original) != nil || original.Proof != proof || !bytes.Equal(original.Body, raw) {
		t.Fatal("retry replaced or altered the first sealed HTTP proof")
	}
	defer clear(original.Body)
	actor, envelope, _, err := verifyConfigurationReceipt(t.Context(), f.f.n.f.v, original, control.Origin,
		control.AssuranceACR, f.f.n.f.now)
	if err != nil || actor != f.f.n.actor.ID || envelope.RequestID != operation || envelope.Action != supportstatus.ReconnectRequestGrant ||
		identity.Hash(envelope.Payload) != inputHash {
		t.Fatal("stored original failed independent Control receipt verification")
	}
	var stored []byte
	var storedHash string
	if err := fixtureOwner.QueryRow(`SELECT command,request_hash FROM public.managed_support_reconnect_commands WHERE id=$1`, id).
		Scan(&stored, &storedHash); err != nil {
		t.Fatal("read disposable canonical command", err)
	}
	command, decodeErr := supportstatus.DecodeReconnectCommand(stored)
	hash, hashErr := supportstatus.ReconnectRequestHash(command)
	canonical, canonicalErr := policy.Canonical(stored)
	if decodeErr != nil || hashErr != nil || canonicalErr != nil || hash != storedHash || !bytes.Equal(stored, canonical) ||
		supportstatus.ValidateReconnectCommandForRequest(command, request) != nil ||
		command.KeyThumbprint != f.f.n.target.Thumbprint || command.AuthorizationBinding !=
		identity.Hash([]byte(f.f.n.target.Thumbprint+"\x00"+f.f.n.target.GrantHash)) {
		t.Fatal("restricted insertion disagrees with Go owner command validation")
	}
	var commands, admissions, audits int
	if err := fixtureOwner.QueryRow(`SELECT
	 (SELECT count(*) FROM public.managed_support_reconnect_commands WHERE device=$1),
	 (SELECT count(*) FROM public.managed_support_reconnect_admissions WHERE command_id=$2),
	 (SELECT count(*) FROM public.catalog_audit WHERE actor=$3 AND action=$4 AND target=$1 AND request_id=$5
	  AND after_hash=$2 AND outcome='allowed')`, request.TargetDevice, id, actor, supportstatus.ReconnectRequestGrant, operation).
		Scan(&commands, &admissions, &audits); err != nil || commands != 1 || admissions != 1 || audits != 2 {
		t.Fatal("restricted-role round trip failed command, admission or audit cardinality", err)
	}
}

func TestReconnectOperatorWithholdsCommittedMetadataAfterExternalEpochChanges(t *testing.T) {
	f := newReconnectAdmissionFixture(t)
	control := f.f.control
	request := reconnectOperatorTestRequest(f.f.supportOperatorTestFixture)
	operation := identity.Hash([]byte("synthetic reconnect postcommit epoch fence"))
	commandID, err := supportreconnectstore.CommandID(f.f.n.actor.ID, operation)
	if err != nil {
		t.Fatal(err)
	}
	epoch := f.f.head.Load()
	backend, err := NewSupportReconnectOperator(control.Store, func(ctx context.Context) (int64, error) {
		var committed bool
		err := fixtureOwner.QueryRowContext(ctx, `SELECT EXISTS(
		 SELECT 1 FROM public.managed_support_reconnect_commands WHERE id=$1)`, commandID).Scan(&committed)
		if committed {
			return epoch + 1, err
		}
		return epoch, err
	})
	if err != nil {
		t.Fatal(err)
	}
	control.SupportReconnect = backend
	body, _ := f.f.call(t, supportstatus.ReconnectRequestGrant, operation, request, http.StatusServiceUnavailable)
	if bytes.Contains(body, []byte(commandID)) {
		t.Fatal("unknown delivery exposed committed metadata")
	}
	var commands, audits int
	if err := fixtureOwner.QueryRow(`SELECT
	 (SELECT count(*) FROM public.managed_support_reconnect_commands WHERE id=$1),
	 (SELECT count(*) FROM public.catalog_audit WHERE request_id=$2 AND action='support.reconnect.suggest' AND outcome='allowed')`,
		commandID, operation).Scan(&commands, &audits); err != nil || commands != 1 || audits != 1 {
		t.Fatal("the committed outcome or required audit was lost", err)
	}
}
