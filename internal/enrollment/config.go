package enrollment

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"github.com/jackc/pgx/v5"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5/stdlib"
	"github.com/nd4y/syn443-control-plane/internal/identity"
)

type Config struct {
	ControlPanelDiscovery bool              `json:"controlPanelDiscovery"`
	OverlayBrokerEnabled  bool              `json:"overlayBrokerEnabled"`
	OverlayServiceID      string            `json:"overlayServiceId"`
	Listen                string            `json:"listen"`
	Origin                string            `json:"origin"`
	Issuer                string            `json:"issuer"`
	PreviousDevice        *PreviousDevice   `json:"previousDevice,omitempty"`
	Audience              string            `json:"audience"`
	ClientID              string            `json:"clientId"`
	Database              string            `json:"database"`
	EncryptionKey         string            `json:"encryptionKey"`
	Roots                 map[string]string `json:"roots"`
	Certificate           string            `json:"certificate"`
	CertificateKey        string            `json:"certificateKey"`
	FixtureHTTP           bool              `json:"fixtureHttp"`
	ChatEnabled           bool              `json:"chatEnabled"`
	ChatWebOrigin         string            `json:"chatWebOrigin"`
	ChatWebClientID       string            `json:"chatWebClientId"`
	ChatWebAudience       string            `json:"chatWebAudience"`
	ChatWebIssuer         string            `json:"chatWebIssuer"`
}

func PrivateFile(path string, max int64) ([]byte, error) {
	info, e := os.Lstat(path)
	if e != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() < 1 || info.Size() > max {
		return nil, errors.New("owner_only_file_required")
	}
	f, e := os.Open(path)
	if e != nil {
		return nil, errors.New("owner_only_file_required")
	}
	defer f.Close()
	opened, e := f.Stat()
	if e != nil || !os.SameFile(info, opened) || opened.Mode().Perm()&0077 != 0 {
		return nil, errors.New("owner_only_file_required")
	}
	raw, e := io.ReadAll(io.LimitReader(f, max+1))
	if e != nil || int64(len(raw)) > max || len(raw) == 0 {
		return nil, errors.New("owner_only_file_required")
	}
	return raw, nil
}
func ReadConfig(path string) (Config, error) {
	var c Config
	raw, e := PrivateFile(path, 65536)
	if e != nil {
		return c, e
	}
	if identity.Decode(raw, &c, true) != nil {
		return c, identity.ErrInvalid
	}
	if c.ValidatePreviousDevice() != nil || c.ValidateChat() != nil || c.OverlayBrokerEnabled && c.OverlayServiceID == "" || c.OverlayServiceID != "" && !regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`).MatchString(c.OverlayServiceID) {
		return c, identity.ErrInvalid
	}
	return c, nil
}
func (c Config) ValidateChat() error {
	if c.ChatWebOrigin == "" && c.ChatWebClientID == "" && c.ChatWebAudience == "" && c.ChatWebIssuer == "" {
		return nil
	}
	u, e := url.Parse(c.ChatWebOrigin)
	if !c.ChatEnabled || e != nil || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Scheme != "https" && !(c.FixtureHTTP && u.Scheme == "http" && u.Hostname() == "127.0.0.1" && u.Port() != "") || len(c.ChatWebClientID) < 1 || len(c.ChatWebClientID) > 128 || len(c.ChatWebAudience) < 1 || len(c.ChatWebAudience) > 128 || c.ChatWebClientID == c.ClientID || c.ChatWebAudience == c.Audience {
		return identity.ErrInvalid
	}
	return nil
}

// APIProviders may tolerate a temporary issuer outage only after the
// enrollment API has installed the validated invitation store. Web chat has
// its own credentials and must never switch to another issuer on failure.
func (c Config) APIProviders(ctx context.Context, transport http.RoundTripper, invitations bool) (*identity.Provider, Verifier, error) {
	if c.ValidateChat() != nil {
		return nil, nil, identity.ErrInvalid
	}
	create := identity.NewProvider
	if invitations {
		create = identity.NewInvitationEnrollmentProvider
	}
	device, err := create(ctx, c.Issuer, c.Audience, c.ClientID, transport, c.FixtureHTTP)
	if err != nil {
		return nil, nil, err
	}
	web, err := c.chatProvider(ctx, transport, invitations)
	if err != nil {
		return nil, nil, err
	}
	return device, web, nil
}

// ChatProvider pins one operator-owned web issuer. An omitted override preserves
// existing deployments; it never tries multiple issuers or borrows device tokens.
func (c Config) ChatProvider(ctx context.Context, transport http.RoundTripper) (Verifier, error) {
	return c.chatProvider(ctx, transport, false)
}

func (c Config) chatProvider(ctx context.Context, transport http.RoundTripper, invitations bool) (Verifier, error) {
	if e := c.ValidateChat(); e != nil {
		return nil, e
	}
	if c.ChatWebOrigin == "" {
		return nil, nil
	}
	issuer := c.Issuer
	if c.ChatWebIssuer != "" {
		issuer = c.ChatWebIssuer
	}
	create := identity.NewProvider
	if invitations && issuer == c.Issuer {
		create = identity.NewInvitationEnrollmentProvider
	}
	provider, e := create(ctx, issuer, c.ChatWebAudience, c.ChatWebClientID, transport, c.FixtureHTTP)
	if e != nil {
		return nil, e
	}
	return provider, nil
}
func OpenStore(c Config) (*Store, error) {
	key, e := base64.StdEncoding.Strict().DecodeString(c.EncryptionKey)
	if e != nil || len(key) != 32 {
		return nil, identity.ErrInvalid
	}
	defer clear(key)
	db, e := openDatabase(c.Database)
	if e != nil {
		return nil, e
	}
	store, e := NewStore(db, key)
	if e != nil {
		db.Close()
	}
	return store, e
}

func openDatabase(dsn string) (*sql.DB, error) {
	parsed, e := pgx.ParseConfig(dsn)
	if e != nil || parsed.User == "" || parsed.Database == "" {
		return nil, identity.ErrInvalid
	}
	if parsed.Host != "127.0.0.1" {
		if parsed.TLSConfig == nil || parsed.TLSConfig.InsecureSkipVerify || parsed.TLSConfig.ServerName == "" {
			return nil, identity.ErrInvalid
		}
		for _, fallback := range parsed.Fallbacks {
			if fallback.TLSConfig == nil || fallback.TLSConfig.InsecureSkipVerify || fallback.TLSConfig.ServerName == "" {
				return nil, identity.ErrInvalid
			}
		}
	}
	parsed.ConnectTimeout = 5 * time.Second
	if parsed.User == "syn443_telemetry_ingest" {
		parsed.RuntimeParams["search_path"] = "pg_catalog,public,pg_temp"
	}
	db := stdlib.OpenDB(*parsed)
	db.SetMaxOpenConns(4)
	db.SetMaxIdleConns(2)
	db.SetConnMaxLifetime(30 * time.Minute)
	return db, nil
}
func PublicRoots(c Config) (map[string]*ecdsa.PublicKey, error) {
	roots := map[string]*ecdsa.PublicKey{}
	if len(c.Roots) < 1 || len(c.Roots) > 4 {
		return nil, identity.ErrInvalid
	}
	for kid, encoded := range c.Roots {
		raw, e := base64.StdEncoding.Strict().DecodeString(encoded)
		if e != nil {
			return nil, e
		}
		parsed, e := x509.ParsePKIXPublicKey(raw)
		if e != nil {
			return nil, e
		}
		key, ok := parsed.(*ecdsa.PublicKey)
		if !ok || key.Curve != elliptic.P256() {
			return nil, identity.ErrInvalid
		}
		roots[kid] = key
	}
	return roots, nil
}

// Refuse accidental owner/superuser deployment before starting a listener or signing work.
func (s *Store) RuntimeRole(ctx context.Context, publisher bool) error {
	expected := "syn443_identity_api"
	if publisher {
		expected = "syn443_identity_publisher"
	}
	var current, session string
	var unsafe bool
	e := s.DB.QueryRowContext(ctx, `SELECT current_user,session_user,
 rolsuper OR rolcreaterole OR rolcreatedb OR rolinherit OR rolbypassrls
 OR EXISTS(SELECT 1 FROM pg_auth_members WHERE member=pg_roles.oid)
 OR has_schema_privilege(current_user,'public','CREATE')
 OR has_column_privilege(current_user,'identity_accounts','grant_hash','UPDATE')
 OR has_table_privilege(current_user,'identity_accounts','INSERT')
 OR has_column_privilege(current_user,'identity_devices','publication_subscription_expiry','INSERT')
 OR has_column_privilege(current_user,'identity_devices','publication_subscription_expiry','UPDATE') <> $1::boolean
 OR has_column_privilege(current_user,'identity_devices','publication_measurement_scope','INSERT')
 OR has_column_privilege(current_user,'identity_devices','publication_measurement_scope','UPDATE') <> $1::boolean
 FROM pg_roles WHERE rolname=current_user`, publisher).Scan(&current, &session, &unsafe)
	if e != nil || unsafe || current != expected || session != expected {
		return ErrDenied
	}
	if publisher {
		if e = s.brokerWriteColumns(ctx, brokerReservationColumns, "retire,withdraw_key"); e != nil {
			return e
		}
		if e = s.DB.QueryRowContext(ctx, `SELECT has_any_column_privilege(current_user,'identity_sessions','SELECT') OR has_table_privilege(current_user,'identity_sessions','INSERT') OR has_any_column_privilege(current_user,'identity_sessions','UPDATE') OR has_table_privilege(current_user,'identity_sessions','DELETE') OR has_table_privilege(current_user,'identity_sessions','TRUNCATE') OR has_table_privilege(current_user,'identity_capability_requests','INSERT') OR NOT has_function_privilege(current_user,'public.identity_capability_session_fence(text,text,bigint,text,text,bigint)','EXECUTE')`).Scan(&unsafe); e != nil || unsafe {
			return ErrDenied
		}
	} else {
		if e = s.DB.QueryRowContext(ctx, `SELECT has_table_privilege(current_user,'identity_capability_versions','INSERT') OR has_any_column_privilege(current_user,'identity_capability_versions','UPDATE') OR has_table_privilege(current_user,'identity_capability_heads','INSERT') OR has_any_column_privilege(current_user,'identity_capability_heads','UPDATE') OR has_column_privilege(current_user,'identity_capability_requests','state','INSERT') OR has_any_column_privilege(current_user,'identity_capability_requests','UPDATE') OR has_function_privilege(current_user,'public.identity_capability_session_fence(text,text,bigint,text,text,bigint)','EXECUTE')`).Scan(&unsafe); e != nil || unsafe {
			return ErrDenied
		}
	}
	if !publisher {
		if e = s.DB.QueryRowContext(ctx, `SELECT has_column_privilege(current_user,'identity_overlay_broker','scope','SELECT') OR has_column_privilege(current_user,'identity_overlay_broker','secret','SELECT') OR has_column_privilege(current_user,'identity_overlay_broker','peer_evidence','SELECT') OR has_any_column_privilege(current_user,'public.identity_overlay_broker','INSERT,UPDATE') OR has_table_privilege(current_user,'identity_overlay_reference_heads','INSERT') OR has_column_privilege(current_user,'identity_overlay_reference_heads','reference','UPDATE')`).Scan(&unsafe); e != nil || unsafe {
			return ErrDenied
		}
		if e = s.DB.QueryRowContext(ctx, `SELECT has_table_privilege(current_user,'identity_overlay_grants','INSERT') OR has_column_privilege(current_user,'identity_overlay_grants','owner','UPDATE') OR has_column_privilege(current_user,'identity_overlay_grants','revoked','UPDATE') OR has_table_privilege(current_user,'identity_overlay_grants','DELETE') OR has_table_privilege(current_user,'identity_overlay_deliveries','DELETE')`).Scan(&unsafe); e != nil || unsafe {
			return ErrDenied
		}
		if e = s.DB.QueryRowContext(ctx, `SELECT has_column_privilege(current_user,'identity_devices','publication','UPDATE')
		 OR has_column_privilege(current_user,'identity_devices','approved','UPDATE')
		 OR has_column_privilege(current_user,'identity_devices','publication_source_policy_revision','UPDATE')
		 OR has_column_privilege(current_user,'identity_devices','publication_source_revision','UPDATE')
		 OR has_column_privilege(current_user,'identity_devices','publication_source_hash','UPDATE')`).Scan(&unsafe); e != nil || unsafe {
			return ErrDenied
		}
		if e = s.DB.QueryRowContext(ctx, `SELECT has_table_privilege(current_user,'chat_admins','INSERT') OR has_column_privilege(current_user,'chat_admins','enabled','UPDATE')
         OR has_any_column_privilege(current_user,'chat_upload_limits','INSERT')
         OR has_table_privilege(current_user,'chat_upload_limits','INSERT,DELETE,TRUNCATE,TRIGGER')
         OR EXISTS (SELECT 1 FROM unnest(ARRAY['singleton','revision','pending_count','pending_bytes','total_bytes','shared_count','shared_bytes','lifetime_hours']) AS c(col)
                    WHERE has_column_privilege(current_user,'chat_upload_limits',c.col,'UPDATE'))
         OR has_table_privilege(current_user,'chat_upload_limits_audit','SELECT,INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER')
         OR has_any_column_privilege(current_user,'chat_upload_limits_audit','SELECT,INSERT,UPDATE')`).Scan(&unsafe); e != nil || unsafe {
			return ErrDenied
		}
	}
	return nil
}
func PrivateKey(path string) (*ecdsa.PrivateKey, error) {
	raw, e := PrivateFile(path, 8192)
	if e != nil {
		return nil, e
	}
	block, rest := pem.Decode(raw)
	if block == nil || len(rest) != 0 || block.Type != "PRIVATE KEY" {
		return nil, identity.ErrInvalid
	}
	key, e := x509.ParsePKCS8PrivateKey(block.Bytes)
	if e != nil {
		return nil, e
	}
	ec, ok := key.(*ecdsa.PrivateKey)
	if !ok || ec.Curve != elliptic.P256() {
		return nil, identity.ErrInvalid
	}
	return ec, nil
}
