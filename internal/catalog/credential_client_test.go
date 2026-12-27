package catalog

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

const syntheticSubscriptionClientID = "bbbbbbbb-bbbb-4bbb-9bbb-bbbbbbbbbbbb"

func TestFetchCredentialVirtualClientRoundTrip(t *testing.T) {
	raw := []byte(`{"url":"https://feed.example.invalid/","headers":{"User-Agent":"SYN443-Subscription/1","Accept":"application/json"},"clientId":"` + syntheticSubscriptionClientID + `"}`)
	store, err := NewStore(&sql.DB{}, bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal("synthetic store unavailable")
	}
	domain := aad("source-secret", "source-one", 3)
	protected, err := store.seal(raw, domain)
	if err != nil || bytes.Contains(protected, []byte(syntheticSubscriptionClientID)) {
		t.Fatal("source credential was not protected")
	}
	for _, other := range []string{aad("source-secret", "source-two", 3), aad("source-secret", "source-one", 4)} {
		if _, err := store.open(protected, other); err == nil {
			t.Fatal("subscription client crossed its source or revision boundary")
		}
	}
	opened, err := store.open(protected, domain)
	if err != nil || !bytes.Equal(opened, raw) {
		t.Fatal("source credential did not round-trip")
	}
	credential, err := ReadFetchCredential(opened)
	if err != nil || credential.ClientID != syntheticSubscriptionClientID {
		t.Fatal("approved subscription client rejected")
	}
	config, err := credential.Config(false)
	if err != nil || config.ClientID != credential.ClientID || len(config.Headers) != 2 || config.Headers["Accept"] != "application/json" {
		t.Fatal("server configuration changed the credential")
	}
	lease := DeviceFetchLease{Credential: credential}
	payload, err := json.Marshal(lease)
	var wire struct {
		Credential json.RawMessage `json:"credential"`
	}
	if err != nil || json.Unmarshal(payload, &wire) != nil || bytes.Count(payload, []byte(`"clientId"`)) != 1 ||
		bytes.Contains(bytes.ToLower(payload), []byte("x-hwid")) {
		t.Fatal("device lease must carry one typed client ID and no hardware header")
	}
	decoded, err := ReadFetchCredential(wire.Credential)
	if err != nil || decoded.ClientID != credential.ClientID || decoded.Headers["User-Agent"] != "SYN443-Subscription/1" {
		t.Fatal("device credential differs from the server source")
	}
	for _, value := range []any{credential, config, lease} {
		if strings.Contains(fmt.Sprintf("%v %+v %#v", value, value, value), syntheticSubscriptionClientID) {
			t.Fatal("credential formatter disclosed the client ID")
		}
	}
}

func TestFetchCredentialVirtualClientRejectsAmbiguousValues(t *testing.T) {
	const member = `"clientId":"` + syntheticSubscriptionClientID + `"`
	for _, field := range []string{
		`"clientId":null`, `"clientId":""`, `"clientId":false`, `"clientId":123`, `"clientId":[]`, `"clientId":{}`,
		`"clientId":" ` + syntheticSubscriptionClientID + `"`,
		`"clientId":"` + strings.ToUpper(syntheticSubscriptionClientID) + `"`,
		strings.Replace(member, "-4", "-1", 1), strings.Replace(member, "-9", "-d", 1),
		strings.Replace(member, "clientId", "clientID", 1), member + "," + member,
		member + `,"client\u0049d":null`, member + `,"headers":{"User-Agent":"SYN443-Server/1"}`,
		member + `,"headers":{"x-Hwid":"synthetic"}`, member + `,"headers":{"X-Device-ID":"synthetic"}`,
		`"headers":{"X-HWID":"synthetic"}`,
	} {
		raw := []byte(`{"url":"https://feed.example.invalid/",` + field + `}`)
		credential, err := ReadFetchCredential(raw)
		if !errors.Is(err, ErrInvalid) || credential.ClientID != "" {
			t.Fatal("invalid source identifier or header was retained")
		}
	}
}

func TestFetchCredentialLegacyLeaseOmitsClientID(t *testing.T) {
	const legacy = `{"url":"https://feed.example.invalid/","headers":{"User-Agent":"SyntheticMobile/1"}}`
	credential, err := ReadFetchCredential([]byte(legacy))
	if err != nil || credential.ClientID != "" {
		t.Fatal("legacy credential acquired an identity")
	}
	config, err := credential.Config(false)
	if err != nil || config.ClientID != "" || config.Headers["User-Agent"] != "SyntheticMobile/1" {
		t.Fatal("legacy server or device configuration changed")
	}
	encoded, err := json.Marshal(credential)
	if err != nil || string(encoded) != legacy {
		t.Fatal("legacy credential wire shape changed")
	}
	for _, validators := range []*DeviceFetchValidators{nil, {ETag: `"synthetic"`}} {
		lease, err := json.Marshal(DeviceFetchLease{Credential: credential, Validators: validators})
		if err != nil || bytes.Contains(lease, []byte(`"clientId"`)) || !bytes.Contains(lease, encoded) {
			t.Fatal("a legacy lease unexpectedly uses the optional client ID")
		}
	}
}
