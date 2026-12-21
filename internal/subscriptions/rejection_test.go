package subscriptions

import (
	"encoding/base64"
	"errors"
	"net/url"
	"strings"
	"testing"
)

func TestRejectedProfileReportsOnlySafeCategories(t *testing.T) {
	const host = "proxy.example.invalid"
	uri := "https://" + host + "?opaque=value"
	xray := func(field string) string {
		return `{"outbounds":[{"protocol":"http","settings":{"servers":[{"address":"proxy.example.invalid","port":443,"users":[{"user":"user","pass":"opaque",` + field + `}]}]}}]}`
	}
	for _, tt := range []struct {
		name, format, raw string
		want              error
	}{
		{"uri-protocol", "uri", "https://first.example.invalid\nunknown://" + host + ":443", ErrProtocol},
		{"uri-field", "uri", uri, ErrField},
		{"base64-field", "base64", base64.StdEncoding.EncodeToString([]byte(uri)), ErrField},
		{"json-protocol", "singbox", string(document(proxy("http"), proxy("unknown"))), ErrProtocol},
		{"json-field", "singbox", `{"outbounds":[{"type":"vless","transport":{"type":"xhttp","xmux":{"opaque":1}}}]}`, ErrField},
		{"xray-protocol", "xray", `{"outbounds":[{"protocol":"opaque"}]}`, ErrProtocol},
		{"xray-field", "xray", xray(`"opaque":"value"`), ErrField},
		{"xray-level", "xray", xray(`"level":0`), ErrXrayUserMetadata},
		{"xray-email", "xray", xray(`"email":"opaque"`), ErrXrayUserMetadata},
		{"yaml-protocol", "mihomo", "proxies:\n  - type: unknown\n    server: " + host + "\n    port: 80", ErrProtocol},
		{"yaml-field", "mihomo", "proxies:\n  - type: http\n    opaque: value\n    server: " + host + "\n    port: 80", ErrField},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Import("source-a", salt(), tt.format, []byte(tt.raw))
			if got != nil || !errors.Is(err, tt.want) || !errors.Is(err, ErrUnsupported) || err.Error() != tt.want.Error() || strings.Contains(err.Error(), "opaque") {
				t.Fatal("expected the closed reason code without raw source or partial profiles", err)
			}
		})
	}
}

func TestUnselectedSettingsDoNotDisappear(t *testing.T) {
	for _, name := range []string{"wsSettings", "grpcSettings", "xhttpSettings", "tlsSettings", "realitySettings"} {
		t.Run(name, func(t *testing.T) {
			const begin = `{"outbounds":[{"protocol":"http","settings":{"servers":[{"address":"proxy.example.invalid","port":443}]},"streamSettings":{"`
			if p, e := Import("source-a", salt(), "xray", []byte(begin+name+`":null}}]}`)); e == nil || p != nil {
				t.Fatal("ignored null settings for a different transport or security mode")
			}
		})
	}
	key := url.Values{"hostKey": {"ssh-ed25519 synthetic-public-host-key"}}
	raw := authURI("ssh", "proxy.example.invalid", key.Encode())
	if p, e := Import("source-a", salt(), "uri", []byte(raw)); e != nil || len(p) != 1 {
		t.Fatal("supported SSH password control failed", e)
	}
	for _, name := range []string{"privateKey", "privateKeyPassphrase"} {
		t.Run(name, func(t *testing.T) {
			if p, e := Import("source-a", salt(), "uri", []byte(raw+"&"+name+"=")); !errors.Is(e, ErrInvalid) || p != nil {
				t.Fatal("password hid an invalid explicit key option")
			}
		})
	}
}
