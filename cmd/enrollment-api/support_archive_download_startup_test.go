package main

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
)

func TestArchiveDownloadStartupRequiresSeparateClosedControlOIDC(t *testing.T) {
	path := filepath.Join(t.TempDir(), "control-oidc.json")
	device := enrollment.Config{ClientID: "device-fixture", Audience: "device-api"}
	raw := `{"issuer":"https://id.example.invalid/realms/test","audience":"control-api","clientId":"control-fixture","mfaAcr":"urn:synthetic:mfa"}`
	calls := 0
	read := func(input string, bound int64) ([]byte, error) {
		calls++
		if input != path || bound != 4096 {
			t.Fatal("unexpected download configuration file access")
		}
		return []byte(raw), nil
	}
	config, err := loadSupportArchiveDownloadOIDC("", nil, device, read)
	if err != nil || config != nil || calls != 0 || installSupportArchiveDownload(context.Background(), nil, config) != nil {
		t.Fatal("unset download option performed work")
	}
	for _, invalid := range []struct {
		path    string
		archive *archiveStartup
	}{{path, nil}, {"relative.json", &archiveStartup{}}} {
		if _, err := loadSupportArchiveDownloadOIDC(invalid.path, invalid.archive, device, read); err == nil || calls != 0 {
			t.Fatal("invalid owner option reached configuration file")
		}
	}
	config, err = loadSupportArchiveDownloadOIDC(path, &archiveStartup{}, device, read)
	if err != nil || config == nil || config.ClientID != "control-fixture" || config.MFAACR != "urn:synthetic:mfa" {
		t.Fatal("valid separate Control OIDC profile rejected")
	}
	for _, change := range []struct{ old, next string }{
		{"control-fixture", "device-fixture"},
		{"control-api", "device-api"},
		{"https://", "http://"},
		{"urn:synthetic:mfa", "invalid space"},
		{`"mfaAcr"`, `"accessToken":"unexpected","mfaAcr"`},
	} {
		bad := strings.Replace(raw, change.old, change.next, 1)
		if _, err := loadSupportArchiveDownloadOIDC(path, &archiveStartup{}, device,
			func(string, int64) ([]byte, error) { return []byte(bad), nil }); err == nil {
			t.Fatal("invalid trust or open configuration accepted")
		}
	}
}
