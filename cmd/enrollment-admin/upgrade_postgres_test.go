//go:build postgres

package main

import (
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/nd4y/syn443-control-plane/internal/catalog"
	"github.com/nd4y/syn443-control-plane/internal/deviceprovisioning"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
)

func newControlPlaneUpgradeFixture(t *testing.T, database string) (*sql.DB, func() error) {
	t.Helper()
	dsn, err := url.Parse(os.Getenv("SYN443_TEST_DATABASE"))
	if err != nil || dsn.Scheme != "postgres" || dsn.Hostname() != "127.0.0.1" || os.Getenv("SYN443_RESTORE_FIXTURE_CONTAINER") == "" {
		t.Fatal("disposable owner fixture required")
	}
	admin, err := sql.Open("pgx", dsn.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { admin.Close() })
	const owner = "Syn443 Upgrade CI"
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		t.Fatal(err)
	}
	password := base64.RawURLEncoding.EncodeToString(secret)
	var createRole string
	if err := admin.QueryRow(`SELECT format('CREATE ROLE %I LOGIN PASSWORD %L',$1::text,$2::text)`, owner, password).Scan(&createRole); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(createRole); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := admin.Exec(`DROP ROLE "Syn443 Upgrade CI"`); err != nil {
			t.Error(err)
		}
	})
	quotedDatabase := pgx.Identifier{database}.Sanitize()
	if _, err := admin.Exec("CREATE DATABASE " + quotedDatabase + ` OWNER "Syn443 Upgrade CI" TEMPLATE template0`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := admin.Exec("DROP DATABASE " + quotedDatabase + " WITH (FORCE)"); err != nil {
			t.Error(err)
		}
	})
	dsn.Path = "/" + database
	dsn.User = url.UserPassword(owner, password)
	db, err := sql.Open("pgx", dsn.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	cfg, err := json.Marshal(enrollment.Config{Database: dsn.String(), EncryptionKey: base64.StdEncoding.EncodeToString(key)})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "owner.json")
	if err := os.WriteFile(path, cfg, 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SYN443_ENROLLMENT_CONFIG", path)
	return db, func() error { return runArguments([]string{"upgrade-control-plane"}, nil, nil) }
}

func TestControlPlaneUpgradeRollsBackLateDDLAndKeepsRevocations(t *testing.T) {
	db, upgrade := newControlPlaneUpgradeFixture(t, "syn443_ci_atomic_owner_upgrade")
	if err := upgrade(); err == nil {
		t.Fatal("empty, unrecognized database accepted")
	}
	execute := func(statement string) {
		t.Helper()
		if _, err := db.Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	for _, schema := range []string{enrollment.Schema, catalog.Schema, invitation.Schema, deviceprovisioning.ConfigurationSchema} {
		execute(schema)
	}
	execute(`INSERT INTO identity_accounts(owner,issuer,subject,enabled,device_limit,valid_until,grant_hash)
		VALUES('fixture-owner','fixture-issuer','fixture-subject',false,1,1,'historical');
		INSERT INTO identity_devices(id,owner,jkt,active,approved,request_body,receipt)
		VALUES('fixture-device','fixture-owner','fixture-key',false,false,'old-request','old-receipt');
		INSERT INTO catalog_acl(actor,action,target_kind,target_id,expires) VALUES('fixture-actor','control.open','control','panel',1);
		DROP INDEX identity_device_search_prefix;
		DROP VIEW catalog_published_references;
		CREATE TABLE catalog_published_references(source_id text,profile_id text);`)

	check := func(upgraded bool) {
		t.Helper()
		var index, grant, binding bool
		err := db.QueryRow(`SELECT to_regclass('public.identity_device_search_prefix') IS NOT NULL,
			has_table_privilege('syn443_source_worker','public.catalog_jobs','SELECT'),
			EXISTS (SELECT 1 FROM identity_devices d JOIN identity_accounts a USING (owner)
				WHERE d.id='fixture-device' AND d.jkt='fixture-key' AND NOT d.active AND NOT d.approved
				AND NOT a.enabled AND a.valid_until=1 AND d.request_body='old-request'::bytea AND d.receipt='old-receipt'::bytea)
			AND EXISTS (SELECT 1 FROM catalog_acl WHERE actor='fixture-actor' AND action='control.open' AND expires=1)`).Scan(&index, &grant, &binding)
		if err != nil || index != upgraded || grant != upgraded || !binding {
			t.Fatalf("index=%v grant=%v original revoked binding and grant=%v: %v", index, grant, binding, err)
		}
	}

	check(false)
	blocker, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Rollback()
	if _, err := blocker.Exec(`SELECT pg_advisory_xact_lock(hashtextextended('syn443/control-plane-upgrade/v1',0))`); err != nil {
		t.Fatal(err)
	}
	if err := upgrade(); err == nil || err.Error() != "control plane upgrade already in progress" {
		t.Fatalf("concurrent owner command: %v", err)
	}
	if err := blocker.Rollback(); err != nil {
		t.Fatal(err)
	}
	var pgErr *pgconn.PgError
	if err := upgrade(); !errors.As(err, &pgErr) || pgErr.Code != "42809" {
		t.Fatalf("expected late view replacement failure, got %v", err)
	}
	check(false)
	execute("DROP TABLE catalog_published_references")
	for i := 0; i < 2; i++ {
		if err := upgrade(); err != nil {
			t.Fatal(err)
		}
		check(true)
	}
	var indexed bool
	if err := db.QueryRow(`SELECT position('managed_configuration_profile_refs' in
		pg_get_viewdef('public.catalog_published_references'::regclass,true))>0`).Scan(&indexed); err != nil || !indexed {
		t.Fatal("missing final reference view", err)
	}
}
