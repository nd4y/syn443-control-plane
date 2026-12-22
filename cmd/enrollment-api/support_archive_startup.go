package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"encoding/base64"
	"path/filepath"
	"strings"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/nd4y/syn443-control-plane/internal/supportarchive"
	"github.com/nd4y/syn443-control-plane/internal/supportstatusauthority"
)

const supportArchiveConfigEnvironment = "SYN443_SUPPORT_ARCHIVE_CONFIG"

// This is a local owner file, never a device/operator wire document. No private
// CONFIG/POLICY signer, DSN, recipient or upload authority is configurable here.
type archiveStartupConfig struct {
	ConfigRoots      map[string]string `json:"configRoots"`
	ArchiveKeyID     string            `json:"archiveKeyId"`
	ArchiveKeyFile   string            `json:"archiveKeyFile"`
	RetentionSeconds int64             `json:"retentionSeconds"`
}

func (archiveStartupConfig) String() string   { return "ArchiveStartupConfig([redacted])" }
func (archiveStartupConfig) GoString() string { return "ArchiveStartupConfig([redacted])" }

type archiveStartup struct {
	head      supportstatusauthority.EpochHead
	roots     map[string]*ecdsa.PublicKey
	codec     *supportarchive.CiphertextCodec
	retention time.Duration
}

func (*archiveStartup) String() string   { return "ArchiveStartup([redacted])" }
func (*archiveStartup) GoString() string { return "ArchiveStartup([redacted])" }

func loadEnrollmentSupportArchive(ctx context.Context, configPath, epochPath string, identityConfig enrollment.Config,
	readFile func(string, int64) ([]byte, error)) (*archiveStartup, error) {
	if configPath == "" && epochPath == "" {
		return nil, nil
	}
	if configPath == "" || epochPath == "" || ctx == nil || ctx.Err() != nil || readFile == nil {
		return nil, identity.ErrInvalid
	}
	raw, err := readFile(configPath, 8192)
	if err != nil {
		clear(raw)
		return nil, identity.ErrInvalid
	}
	defer clear(raw)
	var config archiveStartupConfig
	if len(raw) == 0 || len(raw) > 8192 || identity.Decode(raw, &config, true) != nil ||
		config.RetentionSeconds < 900 || config.RetentionSeconds > 30*24*60*60 ||
		len(config.ArchiveKeyFile) > 4096 || !filepath.IsAbs(config.ArchiveKeyFile) ||
		strings.IndexByte(config.ArchiveKeyFile, 0) >= 0 {
		return nil, identity.ErrInvalid
	}
	roots, err := enrollment.PublicRoots(enrollment.Config{Roots: config.ConfigRoots})
	if err != nil {
		return nil, identity.ErrInvalid
	}
	policyRoots, err := enrollment.PublicRoots(identityConfig)
	if err != nil {
		return nil, identity.ErrInvalid
	}
	roots, _, err = policy.CopySupportArchiveRoots(roots, policyRoots)
	if err != nil {
		return nil, identity.ErrInvalid
	}
	keyFile, err := readFile(config.ArchiveKeyFile, 128)
	if err != nil {
		clear(keyFile)
		return nil, identity.ErrInvalid
	}
	defer clear(keyFile)
	encoded := bytes.TrimSpace(keyFile)
	if len(keyFile) > 128 || len(encoded) != base64.StdEncoding.EncodedLen(32) {
		return nil, identity.ErrInvalid
	}
	key := make([]byte, base64.StdEncoding.DecodedLen(len(encoded)))
	defer clear(key)
	n, err := base64.StdEncoding.Strict().Decode(key, encoded)
	canonical := make([]byte, len(encoded))
	defer clear(canonical)
	if err != nil || n != 32 {
		return nil, identity.ErrInvalid
	}
	base64.StdEncoding.Encode(canonical, key[:n])
	if !bytes.Equal(encoded, canonical) {
		return nil, identity.ErrInvalid
	}
	otherKey, err := base64.StdEncoding.Strict().DecodeString(identityConfig.EncryptionKey)
	defer clear(otherKey)
	if err != nil || len(otherKey) != 32 || bytes.Equal(key[:n], otherKey) {
		return nil, identity.ErrInvalid
	}
	codec, err := supportarchive.NewCiphertextCodec(config.ArchiveKeyID, key[:n])
	if err != nil {
		return nil, identity.ErrInvalid
	}
	head, err := loadEnrollmentSupportStatusEpoch(ctx, epochPath)
	if err != nil || head == nil || ctx.Err() != nil {
		return nil, identity.ErrInvalid
	}
	return &archiveStartup{head, roots, codec, time.Duration(config.RetentionSeconds) * time.Second}, nil
}

// All checks happen before installing the existing immutable backend and before
// the listener starts. This reads catalog privileges, never archive/proof rows;
// it does not install schema, grant privileges or fall back to an owner DSN.
func installEnrollmentSupportArchive(ctx context.Context, api *enrollment.API, config *archiveStartup) error {
	if config == nil {
		return nil
	}
	if ctx == nil || ctx.Err() != nil || api == nil || api.Store == nil || api.Store.DB == nil ||
		config.head == nil || config.codec == nil || len(config.roots) == 0 {
		return identity.ErrInvalid
	}
	check, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := api.Store.RuntimeRole(check, false); err != nil {
		return identity.ErrInvalid
	}
	var allowed bool
	// The authority projection must have an explicit, non-delegable grant to
	// the device API alone. The operator's status projection stays inaccessible.
	err := api.Store.DB.QueryRowContext(check, `SELECT current_user='syn443_identity_api' AND session_user='syn443_identity_api'
 AND EXISTS (
  SELECT 1 FROM pg_catalog.pg_proc p
  WHERE p.oid=pg_catalog.to_regprocedure('public.managed_support_archive_device_authority(text,text,text,text,bigint,bigint,bigint)')
   AND p.prokind='f' AND p.prosecdef AND p.proretset AND p.prorettype='record'::regtype
   AND p.proowner=(SELECT relowner FROM pg_catalog.pg_class WHERE oid='public.managed_support_archive_commands'::regclass)
   AND EXISTS (SELECT 1 FROM pg_catalog.unnest(p.proconfig) s(v) WHERE replace(v,' ','')='search_path=pg_catalog,pg_temp')
   AND p.proacl IS NOT NULL AND pg_catalog.has_function_privilege(current_user,p.oid,'EXECUTE')
   AND NOT EXISTS (SELECT 1 FROM pg_catalog.aclexplode(p.proacl) g
     WHERE g.grantee<>p.proowner AND (g.grantee<>'syn443_identity_api'::regrole::oid OR g.is_grantable)))
 AND NOT COALESCE(pg_catalog.has_sequence_privilege(pg_catalog.to_regclass('public.managed_support_archive_incarnation_sequence'), 'SELECT,USAGE,UPDATE'), true)
 AND NOT EXISTS (SELECT 1 FROM pg_catalog.unnest($1::text[]) AS required(signature)
  WHERE NOT COALESCE(pg_catalog.has_function_privilege(pg_catalog.to_regprocedure(required.signature), 'EXECUTE'), false))
 AND NOT EXISTS (SELECT 1 FROM pg_catalog.unnest($2::text[]) AS private_function(signature)
  WHERE COALESCE(pg_catalog.has_function_privilege(pg_catalog.to_regprocedure(private_function.signature), 'EXECUTE'), true))
 AND NOT EXISTS (SELECT 1 FROM pg_catalog.unnest($3::text[]) AS protected(table_name)
  WHERE pg_catalog.to_regclass(protected.table_name) IS NULL
   OR pg_catalog.has_table_privilege(pg_catalog.to_regclass(protected.table_name), 'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
   OR pg_catalog.has_any_column_privilege(pg_catalog.to_regclass(protected.table_name), 'SELECT,INSERT,UPDATE,REFERENCES'))`,
		[]string{
			"public.managed_support_archive_device_offer(text,text,text,text,bigint,bigint,bigint)",
			"public.managed_support_archive_device_load(text,text,text,text,text,bigint,bigint,bigint)",
			"public.managed_support_archive_device_store(text,text,text,text,text,bigint,bigint,bigint,bytea,bytea,bytea,bigint)",
		}, []string{
			"public.managed_support_archive_device_scope(text,text,text,text,bigint,bigint,bigint)",
			"public.managed_support_archive_device_lock(text,text,text,text,text,bigint,bigint,bigint)",
			"public.managed_support_status_device_session(text,text,text,text,bigint,bigint)",
			"public.managed_support_archive_control_authority(text,text,bigint,bigint)",
			"public.managed_support_archive_control_get(text,text,text,text,text,bigint,bigint,bigint,bigint)",
		}, []string{
			"public.managed_support_archive_incarnations",
			"public.managed_support_archive_commands", "public.managed_support_archive_admissions",
			"public.managed_support_archive_admission_proofs", "public.managed_support_archive_approvals",
			"public.managed_support_archive_permits", "public.managed_support_archive_receipts",
			"public.managed_support_archive_ciphertexts", "public.managed_support_archive_upload_receipts",
		}).Scan(&allowed)
	if err != nil || !allowed || check.Err() != nil {
		return identity.ErrInvalid
	}
	if err := api.InstallSupportArchive(config.head, config.roots, config.codec, config.retention); err != nil || check.Err() != nil {
		return identity.ErrInvalid
	}
	return nil
}
