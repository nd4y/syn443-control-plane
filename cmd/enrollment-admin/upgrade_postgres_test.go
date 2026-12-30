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
		DROP VIEW catalog_source_membership;
		DROP VIEW catalog_assigned_layer_references;
		DROP TABLE managed_configuration_layer_profile_refs;
		ALTER TABLE managed_configuration_heads DROP COLUMN indexed_layer_revision;
		INSERT INTO managed_configuration_previews(id,actor,request_id,body_hash,body,ticket,issued_at_ms,expires_at_ms)
		VALUES('fixture-preview','fixture-actor','fixture-request','fixture-hash',repeat('p',29)::bytea,repeat('t',128),100000,280000);
		INSERT INTO managed_configuration_versions(device,revision,owner,jkt,grant_hash,actor,preview,body_hash,approved_at_ms,approval_receipt)
		VALUES('fixture-device',1,'fixture-owner','fixture-key','historical','fixture-actor','fixture-preview','fixture-hash',100001,repeat('a',29)::bytea);
		INSERT INTO managed_configuration_heads(device,revision,body_hash,indexed_profile_revision)
		VALUES('fixture-device',1,'fixture-hash',1);
		INSERT INTO managed_configuration_profile_refs(device,source_id,profile_id)
		VALUES('fixture-device','fixture-source','fixture-profile');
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
		var table, view, marker, original bool
		err = db.QueryRow(`SELECT to_regclass('public.managed_configuration_layer_profile_refs') IS NOT NULL,
			to_regclass('public.catalog_assigned_layer_references') IS NOT NULL,
			EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid='public.managed_configuration_heads'::regclass
				AND attname='indexed_layer_revision' AND NOT attisdropped),
			EXISTS (SELECT 1 FROM managed_configuration_heads h JOIN managed_configuration_profile_refs r USING(device)
				WHERE h.device='fixture-device' AND h.revision=1 AND h.indexed_profile_revision=1
				AND r.source_id='fixture-source' AND r.profile_id='fixture-profile')`).Scan(&table, &view, &marker, &original)
		if err != nil || table != upgraded || view != upgraded || marker != upgraded || !original {
			t.Fatalf("layer table=%v view=%v marker=%v original profile=%v: %v", table, view, marker, original, err)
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

	// Fail after the new table and marker have been created. The grant on
	// the conflicting relation must roll back with the rest of the DDL.
	execute("CREATE TABLE catalog_assigned_layer_references(source_id text,profile_id text)")
	if err := upgrade(); !errors.As(err, &pgErr) || pgErr.Code != "42809" {
		t.Fatalf("expected late layer view replacement failure, got %v", err)
	}
	var leaked bool
	if err := db.QueryRow(`SELECT has_table_privilege('syn443_control_api','public.catalog_assigned_layer_references','SELECT')`).Scan(&leaked); err != nil || leaked {
		t.Fatal("rolled-back layer view grant", leaked, err)
	}
	execute("DROP TABLE catalog_assigned_layer_references")
	check(false)
	// A conflicting aggregate must not leave the API a new catalog grant.
	execute("CREATE TABLE catalog_source_membership(source_id text,membership bytea)")
	if err := upgrade(); !errors.As(err, &pgErr) || pgErr.Code != "42809" {
		t.Fatalf("expected membership view replacement failure, got %v", err)
	}
	if err := db.QueryRow(`SELECT has_table_privilege('syn443_control_api','public.catalog_source_membership','SELECT')`).Scan(&leaked); err != nil || leaked {
		t.Fatal("rolled-back membership view grant", leaked, err)
	}
	execute("DROP TABLE catalog_source_membership")
	check(false)
	for i := 0; i < 2; i++ {
		if err := upgrade(); err != nil {
			t.Fatal(err)
		}
		check(true)
		checkLayerReferenceUpgrade(t, db, i == 1)
		if i == 0 {
			// Simulate indexing the retained publication before the second upgrade.
			execute(`INSERT INTO managed_configuration_layer_profile_refs(device,source_id,profile_id,kind,id,revision)
				VALUES('fixture-device','fixture-source','fixture-profile','template','fixture-layer',3)
				ON CONFLICT (device,source_id,profile_id,kind,id,revision) DO NOTHING;
				UPDATE managed_configuration_heads SET indexed_layer_revision=revision WHERE device='fixture-device'`)
		}
	}
	var indexed bool
	if err := db.QueryRow(`SELECT position('managed_configuration_profile_refs' in
		pg_get_viewdef('public.catalog_published_references'::regclass,true))>0`).Scan(&indexed); err != nil || !indexed {
		t.Fatal("missing final reference view", err)
	}
}

func checkLayerReferenceUpgrade(t *testing.T, db *sql.DB, indexed bool) {
	t.Helper()
	// An old device/profile index stays authoritative. Only layer attribution
	// is unknown until recovery, and a repeated upgrade must retain that work.
	var projection, published, layers bool
	err := db.QueryRow(`SELECT
		(SELECT array_agg(attname::text ORDER BY attnum)=ARRAY['source_id','profile_id']
		 FROM pg_attribute WHERE attrelid='public.catalog_assigned_layer_references'::regclass
		 AND attnum>0 AND NOT attisdropped),
		(SELECT count(*)=1 AND count(*) FILTER (WHERE source_id='fixture-source' AND profile_id='fixture-profile')=1
		 FROM catalog_published_references),
		EXISTS (SELECT 1 FROM managed_configuration_heads WHERE device='fixture-device'
		 AND indexed_layer_revision=CASE WHEN $1::boolean THEN revision ELSE 0 END)
		AND (SELECT count(*) FROM managed_configuration_layer_profile_refs)=CASE WHEN $1 THEN 1 ELSE 0 END
		AND (SELECT count(*)=1 AND count(*) FILTER (WHERE CASE WHEN $1
		 THEN source_id='fixture-source' AND profile_id='fixture-profile' ELSE source_id IS NULL AND profile_id IS NULL END)=1
		 FROM catalog_assigned_layer_references)`, indexed).Scan(&projection, &published, &layers)
	if err != nil || !projection || !published || !layers {
		t.Fatalf("indexed=%v projection=%v published=%v layers=%v: %v", indexed, projection, published, layers, err)
	}

	var aggregated bool
	if err := db.QueryRow(`SELECT
		(SELECT array_agg(attname::text ORDER BY attnum)=ARRAY['source_id','membership']
		 FROM pg_attribute WHERE attrelid='public.catalog_source_membership'::regclass
		 AND attnum>0 AND NOT attisdropped)
		AND (SELECT count(*)=1 AND count(*) FILTER (WHERE source_id='fixture-source' AND octet_length(membership)=32)=1
		 FROM catalog_source_membership)`).Scan(&aggregated); err != nil || !aggregated {
		t.Fatal("retained assignment has no aggregate", err)
	}

	// The disposable owner has implicit privileges. Check effective service
	// grants explicitly, including access granted to individual columns.
	for _, role := range []string{"syn443_control_api", "syn443_identity_api", "syn443_identity_publisher", "syn443_source_worker", "syn443_overlay_worker"} {
		var view, raw, stamp bool
		err := db.QueryRow(`SELECT
			has_table_privilege($1::name,v,'SELECT')=$2 AND has_any_column_privilege($1::name,v,'SELECT')=$2
			 AND has_table_privilege($1::name,'public.catalog_source_membership','SELECT')=$2
			 AND has_any_column_privilege($1::name,'public.catalog_source_membership','SELECT')=$2
			 AND NOT has_table_privilege($1::name,'public.catalog_source_membership','INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
			 AND NOT has_any_column_privilege($1::name,'public.catalog_source_membership','INSERT,UPDATE,REFERENCES')
			 AND NOT has_table_privilege($1::name,v,'INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
			 AND NOT has_any_column_privilege($1::name,v,'INSERT,UPDATE,REFERENCES'),
			has_table_privilege($1::name,r,'SELECT')=$3 AND has_table_privilege($1::name,r,'INSERT')=$3
			 AND has_table_privilege($1::name,r,'DELETE')=$3 AND has_any_column_privilege($1::name,r,'SELECT,INSERT')=$3
			 AND NOT has_table_privilege($1::name,r,'UPDATE,TRUNCATE,REFERENCES,TRIGGER')
			 AND NOT has_any_column_privilege($1::name,r,'UPDATE,REFERENCES'),
			has_column_privilege($1::name,'public.managed_configuration_heads','indexed_layer_revision','UPDATE')=$3
			FROM (VALUES ('public.catalog_assigned_layer_references'::regclass,
			 'public.managed_configuration_layer_profile_refs'::regclass)) AS objects(v,r)`,
			role, role == "syn443_control_api", role == "syn443_identity_publisher").Scan(&view, &raw, &stamp)
		if err != nil || !view || !raw || !stamp {
			t.Fatalf("%s scope: view=%v raw=%v marker=%v: %v", role, view, raw, stamp, err)
		}
	}
}
