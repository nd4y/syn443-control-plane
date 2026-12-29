package deviceprovisioning

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
)

func TestRevocationInputFailsBeforeStorageAndReceiptStaysClosed(t *testing.T) {
	const device = "synthetic-device"
	actor, request, review := identity.Hash([]byte("actor")), identity.Hash([]byte("apply")), identity.Hash([]byte("read"))
	current := func() time.Time { return time.Unix(100, 0) }
	control := &ConfigurationControl{Store: &enrollment.Store{DB: new(sql.DB)}}
	payload := func(id, confirm, read string) json.RawMessage {
		body, err := json.Marshal(map[string]string{"id": id, "confirmDevice": confirm, "reviewRequestId": read})
		if err != nil {
			t.Fatal(err)
		}
		return body
	}
	for _, raw := range []json.RawMessage{
		nil, payload(device, "different", review), payload(device, device, request),
		payload("*", "*", review), payload(device, device, "short"), payload("", "", review),
		json.RawMessage(`{"id":"a","id":"a","confirmDevice":"a","reviewRequestId":"` + review + `"}`),
	} {
		env := invitation.Envelope{Action: revocationApplyAction, Version: 1, RequestID: request, Payload: raw}
		if result, err := control.applyRevocation(context.Background(), actor, env, 120, current, identity.Hash(raw), true); !errors.Is(err, enrollment.ErrDenied) || result != (RevocationReceipt{}) {
			t.Fatal("invalid request reached the storage path")
		}
	}
	receipt := RevocationReceipt{Device: device, RequestID: request, ControlAccess: "revoked", RecordedAtMs: 100001, ProxyRevocation: "unsupported"}
	if strings.Contains(fmt.Sprintf("%v %#v", receipt, receipt), device) || strings.Contains(fmt.Sprintf("%v %#v", receipt, receipt), request) {
		t.Fatal("sensitive revocation identifiers in logs")
	}
	raw, err := json.Marshal(receipt)
	if err != nil || string(raw) != `{"device":"synthetic-device","requestId":"`+request+`","controlAccess":"revoked","recordedAtMs":100001,"proxyRevocation":"unsupported"}` {
		t.Fatal("open or ambiguous revocation receipt")
	}
}
