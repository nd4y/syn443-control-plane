//go:build postgres

package deviceprovisioning

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/supportarchive"
)

func TestSupportArchiveDownloadHTTPReturnsTheAuditedZIPOnly(t *testing.T) {
	f := newArchiveDownloadFixture(t)
	api := f.upload.api
	server := httptest.NewServer(api)
	defer server.Close()
	address := server.URL + enrollment.SupportArchiveDownloadPath
	token, proof, raw := f.input(t, "audited HTTP download")
	call := func(method, uri string, body []byte, rangeHeader bool, expected ...int) ([]byte, http.Header) {
		t.Helper()
		r, err := http.NewRequestWithContext(t.Context(), method, uri, bytes.NewReader(body))
		if err != nil {
			t.Fatal("could not create isolated HTTP request")
		}
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", "DPoP "+token)
		r.Header.Set("DPoP", proof)
		if rangeHeader {
			r.Header.Set("Range", "bytes=0-8")
		}
		response, err := server.Client().Do(r)
		if err != nil {
			t.Fatal("isolated HTTP download transport failed")
		}
		defer response.Body.Close()
		found := false
		for _, status := range expected {
			found = found || response.StatusCode == status
		}
		if !found {
			t.Fatalf("download status %d outside expected %v", response.StatusCode, expected)
		}
		out, err := io.ReadAll(io.LimitReader(response.Body, supportarchive.MaxArchiveBytes+1))
		if err != nil || len(out) > supportarchive.MaxArchiveBytes {
			t.Fatal("isolated HTTP download exceeded response bound")
		}
		return out, response.Header
	}
	call(http.MethodPost, address, raw, false, http.StatusNotFound)
	if err := api.InstallSupportArchiveDownload(t.Context(), f.chain.f.control.Verifier, f.chain.f.control.AssuranceACR); err != nil {
		t.Fatal("could not opt in to audited HTTP download", err)
	}
	call(http.MethodGet, address, raw, false, http.StatusNotFound)
	call(http.MethodPost, address+"?download=true", raw, false, http.StatusNotFound)
	call(http.MethodPost, address, raw, true, http.StatusBadRequest)
	call(http.MethodPost, address, bytes.Repeat([]byte{32}, 1025), false, http.StatusRequestEntityTooLarge)
	if f.audits(t) != 0 {
		t.Fatal("malformed or disabled HTTP request reached archive audit")
	}
	out, headers := call(http.MethodPost, address, raw, false, http.StatusOK)
	if !bytes.Equal(out, f.zip) || headers.Get("Content-Type") != "application/zip" ||
		headers.Get("Content-Disposition") != `attachment; filename="syn443-support.zip"` || headers.Get("Cache-Control") != "no-store" ||
		headers.Get("X-Content-Type-Options") != "nosniff" || f.audits(t) != 1 {
		t.Fatal("HTTP did not release the first exact audited attachment")
	}
	replay, _ := call(http.MethodPost, address, raw, false, http.StatusForbidden, http.StatusUnauthorized)
	if bytes.Equal(replay, f.zip) || f.audits(t) != 1 {
		t.Fatal("replayed operator proof released or audited another download")
	}
}
