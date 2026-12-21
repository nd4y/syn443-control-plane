package routecheck

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestHTTPSBodyRequiresClosedDigestAndPortableTarget(t *testing.T) {
	hash := strings.Repeat("0123456789abcdef", 4)
	check := Check{Method: "https_body", Target: "https://service.example.invalid:8443/health?path=%2F", ExpectedBodySHA256: hash}
	raw, err := json.Marshal(check)
	if err != nil || !ValidTarget(check) || strings.Contains(fmt.Sprintf("%#v", check), hash) {
		t.Fatal("invalid or unredacted body check")
	}
	var decoded Check
	if json.Unmarshal(raw, &decoded) != nil || decoded != check {
		t.Fatal("digest lost during round trip")
	}
	profile := sampleProfile()
	profile.Leaves[0].Check = check
	if cloneProfile(t, profile).Leaves[0].Check != check {
		t.Fatal("profile leaf changed")
	}
	for _, invalid := range []string{"", hash[:63], hash + "0", strings.ToUpper(hash), "g" + hash[1:], " " + hash[1:], hash + "\n"} {
		bad := check
		bad.ExpectedBodySHA256 = invalid
		body, _ := json.Marshal(bad)
		if ValidTarget(bad) || json.Unmarshal(body, &decoded) == nil {
			t.Fatal("malformed or missing digest accepted")
		}
	}
	for _, target := range []string{"", "http://service.example.invalid/", "https://user@service.example.invalid/", "https://service.example.invalid/#fragment", "https://service.example.invalid/a|b", "https://service.example.invalid/?q=%zz"} {
		bad := check
		bad.Target = target
		if ValidTarget(bad) {
			t.Fatal("body check bypassed the portable HTTPS target rules")
		}
	}
	const base = `{"method":"https_body","target":"https://service.example.invalid/"`
	for _, field := range []string{`null`, `true`, `123`, `{}`, `[]`, `""`} {
		if json.Unmarshal([]byte(base+`,"expected_body_sha256":`+field+`}`), &decoded) == nil {
			t.Fatal("non-digest value accepted")
		}
	}
	for _, field := range []string{`"expected_ip":""`, `"expected_exit_class":""`, `"http_method":"GET"`, `"http_method":""`, `"expected_status":200`, `"expected_status":0`, `"follow_redirects":false`, `"expected_body_sha256":""`, `"target":null`} {
		bad := string(raw[:len(raw)-1]) + "," + field + "}"
		if _, err := DecodePlans([]byte(`[{"outbound":"direct","checks":[` + bad + `]}]`)); err == nil {
			t.Fatal("foreign, repeated or null field admitted")
		}
	}
	for _, hashValue := range []string{"", hash} {
		body := `{"method":"https_status","http_method":"GET","expected_status":200,"target":"https://service.example.invalid/","expected_body_sha256":"` + hashValue + `"}`
		if json.Unmarshal([]byte(body), &decoded) == nil {
			t.Fatal("status accepted a body predicate")
		}
	}
	check.Method = "https_204"
	if ValidTarget(check) {
		t.Fatal("typed legacy check accepted a body predicate")
	}
}
