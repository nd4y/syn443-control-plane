package contract

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/nd4y/syn443-control-plane/internal/identity"
)

func TestAssignedRouteOfferRequestHasNoClientSelector(t *testing.T) {
	for _, raw := range []string{"{}", " { }\n"} {
		if err := DecodeDeviceOfferRequest([]byte(raw)); err != nil {
			t.Fatal("empty authenticated poll rejected")
		}
	}
	for _, raw := range []string{"", "null", "[]", "{}{}", "{\"commandId\":\"other\"}", "{}" + strings.Repeat(" ", MaxDocumentBytes)} {
		if err := DecodeDeviceOfferRequest([]byte(raw)); err == nil {
			t.Fatal("invalid poll accepted")
		}
	}
}

func TestAssignedRouteDeviceOfferOnlyCarriesClosedCommandAndPortablePermit(t *testing.T) {
	result, permit := fixtureRouteDeviceResult()
	encode := base64.RawURLEncoding.EncodeToString
	compact := encode([]byte(`{"typ":"syn443-support-route-diagnostic+jws","alg":"ES256"}`)) + "." +
		encode([]byte(`{}`)) + "." + encode(bytes.Repeat([]byte{1}, 64))
	offer := DeviceOffer{Permit: compact, Command: Command{
		SchemaVersion: 1, Action: Action, CommandID: result.CommandID, TargetDevice: permit.TargetDevice,
		KeyThumbprint: permit.KeyThumbprint, AuthorizationBinding: permit.AuthorizationBinding,
		SecurityEpoch: permit.SecurityEpoch, RevocationFloor: permit.RevocationFloor,
		RequestedAtMs: permit.RequestedAtMs, ExpiresAtMs: permit.RequestedAtMs + 60_000,
		RouteRef: RouteReference{PolicyRevision: 2, ContentHash: strings.Repeat("a", 64), OutboundTag: "static", ProfileID: "home", ProfileRevision: 1},
	}}
	raw, err := json.Marshal(offer)
	if err != nil {
		t.Fatal("fixture offer could not be serialized")
	}
	actual, err := DecodeDeviceOffer(raw)
	if err != nil || actual != offer {
		t.Fatal("exact offer failed round trip")
	}
	shape := string(raw)
	for _, changed := range []string{
		strings.Replace(shape, compact, "dG9v.c21hbGw.YQ", 1),
		strings.Replace(shape, compact, compact+"=", 1),
		strings.Replace(shape, `"permit":`, `"approval":"opaque","permit":`, 1),
		strings.Replace(shape, `"profileId":"home"`, `"profileId":"home","target":"loopback"`, 1),
		strings.Replace(shape, `"profileId":"home"`, `"profileId":"home","profileId":"other"`, 1),
		shape + strings.Repeat(" ", MaxOfferBytes),
	} {
		if _, err := DecodeDeviceOffer([]byte(changed)); err == nil {
			t.Fatal("unbounded or ambiguous offer accepted")
		}
	}
	if strings.Contains(fmt.Sprintf("%v %#v", offer, offer), compact) {
		t.Fatal("offer diagnostics disclosed compact permit")
	}
}

func TestAssignedRouteDeviceReceiptRequiresFirstBytesCurrentPermitAndExactProfileSize(t *testing.T) {
	result, permit := fixtureRouteDeviceResult()
	raw, err := json.Marshal(result)
	if err != nil {
		t.Fatal("fixture result could not be serialized")
	}
	receipt := DeviceReceipt{SchemaVersion: 1, Action: Action, CommandID: result.CommandID, RequestHash: result.RequestHash,
		ResultHash: identity.Hash(raw), AcceptedAtMs: permit.IssuedAtMs + 1}
	wire, err := json.Marshal(receipt)
	if err != nil {
		t.Fatal("fixture receipt could not be serialized")
	}
	actual, err := DecodeDeviceReceipt(wire)
	if err != nil || actual != receipt {
		t.Fatal("exact receipt failed round trip")
	}
	now := receipt.AcceptedAtMs + 1
	if actual.MatchVerifiedResult(raw, permit, result.PermitHash, 1, now) != nil {
		t.Fatal("exact persisted observation rejected")
	}
	whitespace := append([]byte{' '}, raw...)
	if _, err := DecodeResult(whitespace); err != nil {
		t.Fatal("changed bytes must still describe the same typed observation")
	}
	for name, verify := range map[string]func() error{
		"changed exact body":  func() error { return actual.MatchVerifiedResult(whitespace, permit, result.PermitHash, 1, now) },
		"foreign permit":      func() error { return actual.MatchVerifiedResult(raw, permit, identity.Hash([]byte("other")), 1, now) },
		"changed check count": func() error { return actual.MatchVerifiedResult(raw, permit, result.PermitHash, 2, now) },
		"expired":             func() error { return actual.MatchVerifiedResult(raw, permit, result.PermitHash, 1, permit.ExpiresAtMs) },
		"accepted in future":  func() error { return actual.MatchVerifiedResult(raw, permit, result.PermitHash, 1, permit.IssuedAtMs) },
	} {
		t.Run(name, func(t *testing.T) {
			if verify() == nil {
				t.Fatal("mismatched or stale receipt accepted")
			}
		})
	}
	for _, changed := range []string{
		strings.Replace(string(wire), Action, "runtime.reconnect.suggest.v1", 1),
		strings.Replace(string(wire), `"acceptedAtMs":`, `"target":"loopback","acceptedAtMs":`, 1),
		strings.Replace(string(wire), `"acceptedAtMs":1002`, `"acceptedAtMs":1002.0`, 1),
	} {
		if _, err := DecodeDeviceReceipt([]byte(changed)); err == nil {
			t.Fatal("open or ambiguous receipt accepted")
		}
	}
}

func fixtureRouteDeviceResult() (Result, PermitClaims) {
	commandID := identity.Hash([]byte("fixture command"))
	requestHash := identity.Hash([]byte("fixture raw request"))
	return Result{
			SchemaVersion: 1, Action: Action, CommandID: commandID, RequestHash: requestHash,
			PermitHash: identity.Hash([]byte("fixture permit")), Outcome: "TRUE",
			Checks: []CheckResult{{Outcome: "TRUE", Code: "ok"}},
		}, PermitClaims{
			SchemaVersion: 1, Audience: PermitAudience, Scope: Action, CommandID: commandID, RequestHash: requestHash,
			TargetDevice: "test-device", KeyThumbprint: identity.Hash([]byte("fixture key")),
			AuthorizationBinding: identity.Hash([]byte("fixture binding")), SecurityEpoch: 11, RevocationFloor: 2,
			RequestedAtMs: 1000, IssuedAtMs: 1001, ExpiresAtMs: 2000,
		}
}
