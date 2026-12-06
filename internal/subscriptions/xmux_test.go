package subscriptions

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"testing"
)

func xrayXMuxDocument(options map[string]any) []byte {
	return document(map[string]any{
		"protocol": "vless",
		"settings": map[string]any{"vnext": []any{map[string]any{
			"address": "proxy.example.invalid", "port": 443, "users": []any{map[string]any{"id": syntheticID()}},
		}}},
		"streamSettings": map[string]any{"network": "xhttp", "xhttpSettings": options},
	})
}

func TestXHTTPXMuxEquivalentProviderFormats(t *testing.T) {
	const wantXMux = `{"c_max_reuse_times":7,"h_keep_alive_period":-1,"h_max_request_times":2147483647,"h_max_reusable_secs":{"from":30,"to":60},"max_concurrency":{"from":2,"to":4},"max_connections":0}`
	native := proxy("vless")
	native["transport"] = map[string]any{
		"type": "xhttp", "path": "/transport", "mode": "packet-up", "headers": map[string]any{"Referer": "https://cover.example.invalid/"},
		"xmux": json.RawMessage(`{"max_concurrency":{"from":2,"to":4},"max_connections":0,"c_max_reuse_times":"7","h_max_request_times":2147483647,"h_max_reusable_secs":"30-60","h_keep_alive_period":-1}`),
	}
	want := imported(t, "singbox", document(native))[0]
	if !bytes.Contains(want.Outbound, []byte(wantXMux)) {
		t.Fatal("incorrect canonical XMux profile")
	}
	xray := json.RawMessage(`{"maxConcurrency":"2-4","maxConnections":"0","cMaxReuseTimes":{"from":7,"to":7},"hMaxRequestTimes":2147483647,"hMaxReusableSecs":{"from":30,"to":60},"hKeepAlivePeriod":-1}`)
	headers := map[string]any{"Referer": "https://cover.example.invalid/"}
	xrayExtra := map[string]any{"xmux": xray, "headers": headers}
	extraJSON, err := json.Marshal(xrayExtra)
	if err != nil {
		t.Fatal(err)
	}
	uri := "vless://" + syntheticID() + "@proxy.example.invalid:443?type=xhttp&path=%2Ftransport&mode=packet-up&extra=" + url.QueryEscape(string(extraJSON))
	mihomo := "proxies:\n  - name: Synthetic\n    type: vless\n    server: proxy.example.invalid\n    port: 443\n    uuid: " + syntheticID() + `
    network: xhttp
    xhttp-opts:
      path: /transport
      mode: packet-up
      headers: {Referer: 'https://cover.example.invalid/'}
      reuse-settings:
        max-concurrency: "2-4"
        max-connections: 0
        c-max-reuse-times: 7
        h-max-request-times: 2147483647
        h-max-reusable-secs: {from: 30, to: 60}
        h-keep-alive-period: -1
`
	for _, tc := range []struct {
		name, format string
		input        []byte
	}{
		{"Xray top-level", "xray", xrayXMuxDocument(map[string]any{"path": "/transport", "mode": "packet-up", "xmux": xray, "headers": headers})},
		{"Xray extra", "xray", xrayXMuxDocument(map[string]any{"path": "/transport", "mode": "packet-up", "extra": xrayExtra})},
		{"VLESS share link", "uri", []byte(uri)},
		{"Base64 share link", "base64", []byte(base64.StdEncoding.EncodeToString([]byte(uri)))},
		{"Mihomo reuse settings", "mihomo", []byte(mihomo)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := imported(t, tc.format, tc.input)[0]
			if got.ID != want.ID || !bytes.Equal(got.Outbound, want.Outbound) {
				t.Fatal("provider import changed canonical connection")
			}
		})
	}
	decoded, err := DecodeJSON(want.Outbound)
	if err != nil || ValidateOutbound(decoded.(map[string]any)) != nil {
		t.Fatal("canonical profile rejected by catalogue validation")
	}
}

func TestXHTTPXMuxRejectsInvalidProviderAndPublishedShapes(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
		err  error
	}{
		{"wrong container", "null", ErrInvalid},
		{"incorrect casing", `{"maxConcurrency":2}`, ErrUnsupported},
		{"unknown setting", `{"download_settings":{}}`, ErrUnsupported},
		{"both ceilings positive", `{"max_concurrency":{"from":0,"to":2},"max_connections":2}`, ErrAmbiguous},
		{"reversed interval", `{"max_concurrency":"4-2"}`, ErrInvalid},
		{"negative range", `{"max_concurrency":-1}`, ErrInvalid},
		{"missing endpoint", `{"max_connections":{"to":2}}`, ErrInvalid},
		{"foreign endpoint name", `{"max_connections":{"from":1,"high":2}}`, ErrInvalid},
		{"extra endpoint", `{"max_connections":{"from":1,"to":2,"high":3}}`, ErrInvalid},
		{"fractional limit", `{"max_connections":1.5}`, ErrInvalid},
		{"overflows limit", `{"max_connections":2147483648}`, ErrInvalid},
		{"overflow interval", `{"max_connections":"1-2147483648"}`, ErrInvalid},
		{"keepalive range", `{"h_keep_alive_period":"5-10"}`, ErrInvalid},
		{"keepalive string", `{"h_keep_alive_period":"5"}`, ErrInvalid},
		{"keepalive boolean", `{"h_keep_alive_period":true}`, ErrInvalid},
		{"keepalive duration overflow", `{"h_keep_alive_period":9223372036854775807}`, ErrInvalid},
		{"keepalive signed overflow", `{"h_keep_alive_period":-2147483649}`, ErrInvalid},
		{"duplicate JSON field", `{"max_connections":2,"max_connections":3}`, ErrInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := proxy("vless")
			m["transport"] = map[string]any{"type": "xhttp", "xmux": json.RawMessage(tc.body)}
			if _, err := Import("source-a", salt(), "singbox", document(m)); !errors.Is(err, tc.err) {
				t.Fatalf("wrong import outcome: %v", err)
			}
		})
	}
	publishedProfile := proxy("vless")
	publishedProfile["transport"] = map[string]any{"type": "xhttp", "xmux": map[string]any{"max_connections": "2-4"}}
	if err := ValidateOutbound(publishedProfile); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unconverted string admitted to published configuration: %v", err)
	}
	publishedProfile["transport"] = map[string]any{"type": "ws", "xmux": map[string]any{"max_connections": json.Number("2")}}
	if err := ValidateOutbound(publishedProfile); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("XMux admitted on another transport: %v", err)
	}
}

func TestXHTTPXMuxRejectsAmbiguousOrUnsupportedExtra(t *testing.T) {
	settings := map[string]any{"maxConnections": 2}
	for _, tc := range []struct {
		name string
		opts map[string]any
		err  error
	}{
		{"two placements", map[string]any{"xmux": settings, "extra": map[string]any{"xmux": settings}}, ErrAmbiguous},
		{"outer headers shadowed", map[string]any{"headers": map[string]string{"Referer": "https://cover.example.invalid/"}, "extra": map[string]any{"xmux": settings}}, ErrAmbiguous},
		{"unrelated nested option", map[string]any{"extra": map[string]any{"xmux": settings, "downloadSettings": map[string]any{}}}, ErrUnsupported},
		{"non-XMux extra", map[string]any{"extra": map[string]any{"headers": map[string]any{}}}, ErrUnsupported},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Import("source-a", salt(), "xray", xrayXMuxDocument(tc.opts)); !errors.Is(err, tc.err) {
				t.Fatalf("wrong Xray outcome: %v", err)
			}
		})
	}
	base := "vless://" + syntheticID() + "@proxy.example.invalid:443?type="
	extra := "&extra=" + url.QueryEscape(`{"xmux":{"maxConnections":2}}`)
	for _, tc := range []struct {
		query string
		err   error
	}{
		{"ws" + extra, ErrUnsupported},
		{"xhttp" + extra + extra, ErrInvalid},
		{"xhttp&extra=" + url.QueryEscape(`{"xmux":{"maxConnections":2},"xmux":{"maxConnections":3}}`), ErrInvalid},
		{"xhttp&extra=", ErrInvalid},
	} {
		if _, err := Import("source-a", salt(), "uri", []byte(base+tc.query)); !errors.Is(err, tc.err) {
			t.Fatalf("wrong share-link outcome: %v", err)
		}
	}
	mihomo := "proxies:\n  - name: Synthetic\n    type: vless\n    server: proxy.example.invalid\n    port: 443\n    uuid: " + syntheticID() + `
    network: xhttp
    xhttp-opts:
      reuse-settings:
        max-connections: 2.0
`
	if _, err := Import("source-a", salt(), "mihomo", []byte(mihomo)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("YAML float admitted as an integer limit: %v", err)
	}
}
