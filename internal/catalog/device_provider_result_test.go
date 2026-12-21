package catalog

import (
	"encoding/binary"
	"net/http"
	"strings"
	"testing"
)

func fixtureProviderResult(metadata, body string) []byte {
	p := append([]byte{}, deviceProviderMagic...)
	p = binary.BigEndian.AppendUint16(p, uint16(len(metadata)))
	return append(append(p, metadata...), body...)
}

func TestVersionedDeviceProviderExplicitEmptyResponse(t *testing.T) {
	const quota = "upload=1;download=2;total=10"
	for _, tc := range []struct {
		frame     string
		status    int
		wantQuota string
	}{
		{`{"status":200,"empty":true}`, http.StatusOK, ""},
		{`{"status":204,"empty":true}`, http.StatusNoContent, ""},
		{`{"status":200,"quota":"` + quota + `","empty":true}`, http.StatusOK, quota},
		{`{"empty":true,"status":204,"quota":"` + quota + `"}`, http.StatusNoContent, quota},
	} {
		meta, body, err := readDeviceProviderResult(fixtureProviderResult(tc.frame, ""))
		if err != nil || meta != (deviceProviderMetadata{Status: tc.status, Empty: true, Quota: tc.wantQuota}) || len(body) != 0 {
			t.Fatal("explicit empty response lost", tc.status, err)
		}
	}
	for i, frame := range []string{
		`{"status":204}`, `{"empty":true}`, `{"status":200,"quota":"ok"}`,
		`{"status":200,"empty":false}`, `{"status":204,"empty":"true"}`,
		`{"status":200,"empty":1}`, `{"status":200,"empty":null}`,
		`{"status":204,"Empty":true}`, `{"status":204,"empty":true,"empty":true}`,
		`{"status":204,"empty":true,"quota":null}`, `{"status":200,"empty":true,"quota":1}`,
		`{"status":200,"empty":true,"quota":"\tbad"}`, `{"status":200,"empty":true,"body":""}`,
		`{"status":204,"empty":true,"etag":""}`, `{"status":200,"empty":true,"lastModified":""}`,
		`{"status":200,"empty":true,"etag":"\"known\""}`,
		`{"status":304,"empty":true}`, `{"status":304,"empty":false}`,
		`{"status":410,"empty":true}`, `{"status":206,"empty":true}`, `{"status":503,"empty":true}`,
	} {
		if _, _, err := readDeviceProviderResult(fixtureProviderResult(frame, "")); err != ErrInvalid {
			t.Fatal("accepted invalid empty metadata", i)
		}
	}
	for i, raw := range [][]byte{
		nil,
		fixtureProviderResult(`{"status":200,"empty":true}`, " "),
		fixtureProviderResult(`{"status":204,"empty":true}`, "\x00"),
		fixtureProviderResult(`{"status":200,"empty":false}`, "http://proxy.example.invalid:443"),
	} {
		if _, _, err := readDeviceProviderResult(raw); err != ErrInvalid {
			t.Fatal("accepted invalid provider body", i)
		}
	}
}

func TestVersionedDeviceProviderExplicitHTMLResponse(t *testing.T) {
	const quota = "upload=1;download=2;total=10;expire=99"
	for _, tc := range []struct{ frame, quota string }{
		{`{"html":true,"status":200}`, ""},
		{`{"html":true,"quota":"` + quota + `","status":200}`, quota},
	} {
		meta, body, err := readDeviceProviderResult(fixtureProviderResult(tc.frame, ""))
		if err != nil || meta != (deviceProviderMetadata{Status: http.StatusOK, HTML: true, Quota: tc.quota}) || len(body) != 0 {
			t.Fatal("explicit HTML rejection lost")
		}
	}
	for i, frame := range []string{
		`{"html":true}`, `{"html":true,"status":"200"}`,
		`{"status":200,"html":false}`, `{"status":200,"html":null}`,
		`{"status":200,"html":"true"}`, `{"status":200,"html":1}`,
		`{"status":200,"HTML":true}`, `{"status":200,"html":true,"html":true}`,
		`{"status":200,"html":true,"empty":true}`, `{"status":200,"html":true,"empty":false}`,
		`{"status":200,"html":false,"empty":true}`, `{"status":200,"html":null,"empty":true}`,
		`{"status":200,"html":true,"etag":""}`, `{"status":200,"html":true,"lastModified":""}`,
		`{"status":200,"html":true,"etag":"\"known\""}`, `{"status":200,"html":true,"body":""}`,
		`{"status":200,"html":true,"quota":""}`, `{"status":200,"html":true,"quota":"  "}`,
		`{"status":200,"html":true,"quota":null}`, `{"status":200,"html":true,"quota":123}`,
		`{"status":200,"html":true,"quota":"bad\tvalue"}`,
		`{"status":200,"html":true,"quota":"` + strings.Repeat("x", 1025) + `"}`,
		`{"status":204,"html":true}`, `{"status":304,"html":true}`,
		`{"status":401,"html":true}`, `{"status":410,"html":true}`, `{"status":503,"html":true}`,
	} {
		if _, _, err := readDeviceProviderResult(fixtureProviderResult(frame, "")); err != ErrInvalid {
			t.Fatal("invalid HTML metadata accepted", i)
		}
	}
	for _, marker := range []string{"true", "false", "null"} {
		raw := fixtureProviderResult(`{"status":200,"html":`+marker+`}`, "http://node.example.invalid:443")
		if _, _, err := readDeviceProviderResult(raw); err != ErrInvalid {
			t.Fatal("HTML marker allowed provider bytes", marker)
		}
	}
}

func TestVersionedDeviceProviderResultBoundsAndLegacyBody(t *testing.T) {
	const body = "http://proxy.example.invalid:443"
	for _, input := range [][]byte{[]byte(body), fixtureProviderResult(`{"status":200,"etag":"W/\"known\""}`, body)} {
		metadata, read, err := readDeviceProviderResult(input)
		if err != nil || metadata.Status != http.StatusOK || string(read) != body {
			t.Fatal("valid provider body was lost")
		}
	}
	result, read, err := readDeviceProviderResult(fixtureProviderResult(`{"status":304}`, ""))
	if err != nil || result.Status != http.StatusNotModified || len(read) != 0 {
		t.Fatal("valid 304 frame was lost")
	}
	result, read, err = readDeviceProviderResult(fixtureProviderResult(`{"status":410}`, ""))
	if err != nil || result.Status != http.StatusGone || len(read) != 0 {
		t.Fatal("body-free revocation status was lost")
	}
	for _, invalid := range [][]byte{
		fixtureProviderResult(`{"status":304}`, body),
		fixtureProviderResult(`{"status":200}`, ""),
		fixtureProviderResult(`{"status":200,"ETag":"\"uppercase\""}`, body),
		fixtureProviderResult(`{"status":200,"status":304}`, body),
		fixtureProviderResult(`{"status":200,"etag":"\"header\r\nInjection\""}`, body),
		fixtureProviderResult(`{"status":200,"lastModified":"bad-date"}`, body),
		fixtureProviderResult(`{"status":200,"quota":"\tbad"}`, body),
		fixtureProviderResult(`{"status":200,"etag":null}`, body),
		fixtureProviderResult(`{"status":410}`, body),
		fixtureProviderResult(`{"status":410,"etag":""}`, ""),
		append([]byte{0}, []byte(body)...),
	} {
		if _, _, err := readDeviceProviderResult(invalid); err == nil {
			t.Fatal("invalid versioned result accepted")
		}
	}
}
