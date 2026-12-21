package subscriptions

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"testing"
)

func scalarExtraURI(extra string) string {
	uri := url.URL{Scheme: "vless", User: url.User(syntheticID()), Host: "proxy.example.invalid:443"}
	uri.RawQuery = url.Values{"type": {"xhttp"}, "extra": {extra}}.Encode()
	return uri.String()
}

func TestJSONScalarEscapesRejectLossyInput(t *testing.T) {
	const proxyFields = `"type":"http","server":"proxy.example.invalid","server_port":443`
	const first = `{"type":"http","server":"first.example.invalid","server_port":80}`
	const prefix = `{"outbounds":[` + first + `,{` + proxyFields + `,`
	for _, tc := range []struct{ name, format, raw string }{
		{"metadata-key", "singbox", `{"unknown\uD800":true,"outbounds":[` + first + `]}`},
		{"profile-key", "singbox", prefix + `"unknown\udc00":true}]}`},
		{"high", "singbox", prefix + `"password":"before\uD800after"}]}`},
		{"low", "singbox", prefix + `"password":"\uDFFF"}]}`},
		{"reversed", "singbox", prefix + `"password":"\uDC00\uD800"}]}`},
		{"two-high", "singbox", prefix + `"password":"\uD800\uDBFF"}]}`},
		{"ordinary-after-high", "singbox", prefix + `"password":"\uD800\u0061"}]}`},
		{"escaped-low", "singbox", prefix + `"password":"\uD800\\uDC00"}]}`},
		{"odd-backslashes", "singbox", prefix + `"password":"\\\uD800"}]}`},
		{"xray-pass", "xray", `{"outbounds":[{"protocol":"http","settings":{"servers":[{"address":"proxy.example.invalid","port":443,"users":[{"user":"fixture","pass":"\udc00"}]}]}}]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Import("source-a", salt(), tc.format, []byte(tc.raw))
			if !errors.Is(err, ErrInvalid) || got != nil {
				t.Fatal("invalid scalar did not reject the complete subscription", err)
			}
		})
	}
	for _, format := range []string{"uri", "base64"} {
		t.Run(format, func(t *testing.T) {
			for _, extra := range []string{
				`{"xmux":{},"headers":{"X-\uD800":"fixture"}}`,
				`{"xmux":{},"headers":{"X-Fixture":"\udfff"}}`,
			} {
				raw := []byte("http://first.example.invalid:80\n" + scalarExtraURI(extra))
				if format == "base64" {
					raw = []byte(base64.StdEncoding.EncodeToString(raw))
				}
				if got, err := Import("source-a", salt(), format, raw); !errors.Is(err, ErrInvalid) || got != nil {
					t.Fatal("lossy XHTTP extra produced profiles", err)
				}
			}
		})
	}
	for _, raw := range []string{`"\`, `"\uD80`, `"\uD800\uDC`, `"\uD800\uDC0Z"`} {
		if _, err := DecodeJSON([]byte(raw)); !errors.Is(err, ErrInvalid) {
			t.Fatal("broken escape accepted")
		}
	}
}

func TestJSONScalarEscapesPreservePairsAndLiterals(t *testing.T) {
	const input = `{"outbounds":[{"type":"http","server":"proxy.example.invalid","server_port":443,"password":`
	for _, tc := range []struct{ name, encoded, want string }{
		{"pair", `\ud83D\uDE80`, "\U0001f680"},
		{"bounds", `\uD800\uDC00\uDBFF\uDFFF`, "\U00010000\U0010ffff"},
		{"literal-replacement", "\ufffd", "\ufffd"},
		{"escaped-replacement", `\uFFFD`, "\ufffd"},
		{"literal-escape", `\\uD800`, `\uD800`},
		{"paired-after-backslash", `\\\uD83D\uDE80`, "\\\U0001f680"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := imported(t, "singbox", []byte(input+`"`+tc.encoded+`"}]}`))
			literal, err := json.Marshal(tc.want)
			if err != nil {
				t.Fatal(err)
			}
			want := imported(t, "singbox", []byte(input+string(literal)+`}]}`))
			var fields map[string]any
			if len(got) != 1 || len(want) != 1 || got[0].ID != want[0].ID || !bytes.Equal(got[0].Outbound, want[0].Outbound) ||
				json.Unmarshal(got[0].Outbound, &fields) != nil || fields["password"] != tc.want {
				t.Fatal("supported scalar changed the credential or profile identity")
			}
		})
	}
	const extra = `{"xmux":{},"headers":{"X-\u0041":"\\uD800\uFFFD\ud83d\uDE80"}}`
	got := imported(t, "uri", []byte(scalarExtraURI(extra)))
	header, err := json.Marshal(map[string]string{"X-A": "\\uD800\ufffd\U0001f680"})
	if err != nil || len(got) != 1 || !bytes.Contains(got[0].Outbound, header) {
		t.Fatal("valid XHTTP extra did not retain key and value")
	}
}
