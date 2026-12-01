package main

import (
	"context"
	"net/url"
	"path/filepath"
	"strings"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
)

const supportArchiveDownloadOIDCEnvironment = "SYN443_SUPPORT_ARCHIVE_DOWNLOAD_OIDC_CONFIG"

type supportArchiveDownloadOIDC struct {
	Issuer   string `json:"issuer"`
	Audience string `json:"audience"`
	ClientID string `json:"clientId"`
	MFAACR   string `json:"mfaAcr"`
}

func loadSupportArchiveDownloadOIDC(path string, archive *archiveStartup, device enrollment.Config,
	read func(string, int64) ([]byte, error)) (*supportArchiveDownloadOIDC, error) {
	if path == "" {
		return nil, nil
	}
	if archive == nil || read == nil || !filepath.IsAbs(path) || len(path) > 4096 || strings.IndexByte(path, 0) >= 0 {
		return nil, identity.ErrInvalid
	}
	raw, err := read(path, 4096)
	defer clear(raw)
	var config supportArchiveDownloadOIDC
	if err != nil || len(raw) > 4096 || identity.Decode(raw, &config, true) != nil {
		return nil, identity.ErrInvalid
	}
	issuer, err := url.Parse(config.Issuer)
	if err != nil || issuer.Scheme != "https" || issuer.Host == "" || issuer.User != nil ||
		issuer.RawQuery != "" || issuer.Fragment != "" || issuer.ForceQuery || strings.HasSuffix(config.Issuer, "/") ||
		config.ClientID == device.ClientID || config.Audience == device.Audience {
		return nil, identity.ErrInvalid
	}
	for _, value := range []string{config.Audience, config.ClientID, config.MFAACR} {
		if len(value) < 1 || len(value) > 128 || strings.IndexFunc(value, func(r rune) bool { return r < 33 || r > 126 }) >= 0 {
			return nil, identity.ErrInvalid
		}
	}
	return &config, nil
}

func installSupportArchiveDownload(ctx context.Context, api *enrollment.API, config *supportArchiveDownloadOIDC) error {
	if config == nil {
		return nil
	}
	if ctx == nil || ctx.Err() != nil || api == nil {
		return identity.ErrInvalid
	}
	bounded, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	provider, err := identity.NewProvider(bounded, config.Issuer, config.Audience, config.ClientID, nil, false)
	if err != nil {
		return identity.ErrInvalid
	}
	return api.InstallSupportArchiveDownload(bounded, provider, config.MFAACR)
}
