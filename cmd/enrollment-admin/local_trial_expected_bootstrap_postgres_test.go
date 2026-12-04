//go:build postgres

package main

import (
	"context"
	"crypto/ecdsa"
	"database/sql"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/bootstrap"
	"github.com/nd4y/syn443-control-plane/internal/catalog"
	"github.com/nd4y/syn443-control-plane/internal/deviceprovisioning"
	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
)

func runFixtureExpectedBootstrapCommand(t *testing.T, v localTrialExpectedBootstrapInput) (localTrialExpectedBootstrapReceipt, error) {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "expected-profile.json")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SYN443_LOCAL_TRIAL_BOOTSTRAP", path)
	f, err := os.CreateTemp(dir, "receipt")
	if err != nil {
		t.Fatal(err)
	}
	savedStdout := os.Stdout
	os.Stdout = f
	defer func() { os.Stdout = savedStdout; f.Close() }()

	commandErr := runArguments([]string{"put-local-trial-bootstrap"}, nil, nil)
	raw, err = os.ReadFile(f.Name())
	if err != nil {
		t.Fatal(err)
	}
	var receipt localTrialExpectedBootstrapReceipt
	if commandErr != nil {
		if len(raw) != 0 {
			t.Fatal("failed owner command emitted an acknowledgement")
		}
		return receipt, commandErr
	}
	if identity.DecodeOperatorDocument(raw, &receipt) != nil {
		t.Fatal("success receipt is not a closed acknowledgement")
	}
	return receipt, nil
}

func TestLocalTrialExpectedBootstrapOwnerCommandKeepsItsExactBinding(t *testing.T) {
	const database = "syn443_ci_expected_local_bootstrap"
	const device = "synthetic-device-bootstrap"
	const issuer = "https://identity.example.invalid/realms/test"
	db, upgrade := newControlPlaneUpgradeFixture(t, database)
	for _, definition := range []string{enrollment.Schema, catalog.Schema, invitation.Schema, deviceprovisioning.ConfigurationSchema} {
		if _, err := db.Exec(definition); err != nil {
			t.Fatal("explicit baseline install", err)
		}
	}
	if err := upgrade(); err != nil {
		t.Fatal(err)
	}
	owner := identity.Hash([]byte(issuer + "\x00synthetic-subject"))
	holder := identity.Hash([]byte("synthetic bootstrap enrolled key"))
	var now time.Time
	if err := db.QueryRow(`SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO identity_accounts(owner,issuer,subject,enabled,device_limit,valid_until,grant_hash)
 VALUES($1,$2,'synthetic-subject',true,1,$3,$4)`, owner, issuer, now.Add(time.Hour).Unix(), identity.Hash([]byte("synthetic grant"))); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO identity_devices(id,owner,jkt,active,approved,request_body,receipt)
 VALUES($1,$2,$3,true,true,'synthetic request','synthetic receipt')`, device, owner, holder); err != nil {
		t.Fatal(err)
	}
	root, rootSPKI := profileKey(t)
	otherRoot, otherSPKI := profileKey(t)
	_, onlineSPKI := profileKey(t)
	anchor := bootstrap.Anchor{ID: "synthetic-root", SPKI: rootSPKI, Epoch: 1}
	otherAnchor := bootstrap.Anchor{ID: "synthetic-root", SPKI: otherSPKI, Epoch: 1}

	input := func(expected, revision int64, a bootstrap.Anchor, signingKey *ecdsa.PrivateKey, at time.Time, limit ...time.Time) localTrialExpectedBootstrapInput {
		t.Helper()
		expires := at.Add(10 * time.Minute)
		if len(limit) == 1 {
			expires = limit[0]
		}
		d := bootstrap.Descriptor{SchemaVersion: 1, Audience: "syn443-client-bootstrap", RootEpoch: 1, Revision: revision,
			ServiceID: "synthetic-public-service", Issuer: issuer, ClientID: "syn443-android", APIOrigin: "https://api.example.invalid",
			Roots: map[string]string{"publication": onlineSPKI}, IssuedAt: at.Unix(), NotBefore: at.Unix(), Expires: expires.Unix()}
		raw, err := bootstrap.SignDescriptor(d, a, signingKey, at)
		if err != nil {
			t.Fatal("sign synthetic descriptor", err)
		}
		_, floor, err := bootstrap.VerifyDescriptor(raw, a, bootstrap.Floor{}, at)
		if err != nil {
			t.Fatal("derive exact synthetic descriptor floor", err)
		}
		return localTrialExpectedBootstrapInput{SchemaVersion: 1, Device: device, Owner: owner, KeyThumbprint: holder,
			ExpectedRegistryRevision: &expected, Descriptor: raw, Anchor: a, Floor: floor}
	}
	first := input(0, 4, anchor, root, now)
	if _, err := runFixtureExpectedBootstrapCommand(t, first); !errors.Is(err, enrollment.ErrDenied) {
		t.Fatal("command used uninstalled registry", err)
	}
	if err := runArguments([]string{"upgrade-local-trial-admission"}, nil, nil); err != nil {
		t.Fatal("upgrade registry", err)
	}
	wrong := first
	wrong.KeyThumbprint = identity.Hash([]byte("unrelated enrolled key"))
	if _, err := runFixtureExpectedBootstrapCommand(t, wrong); !errors.Is(err, enrollment.ErrDenied) {
		t.Fatal("foreign enrolled key accepted", err)
	}
	wrong = first
	wrong.Floor.Hash = identity.Hash([]byte("other installed floor"))
	if _, err := runFixtureExpectedBootstrapCommand(t, wrong); !errors.Is(err, enrollment.ErrDenied) {
		t.Fatal("foreign exact floor accepted", err)
	}
	wrong = first
	wrong.ExpectedRegistryRevision = nil
	if _, err := runFixtureExpectedBootstrapCommand(t, wrong); !errors.Is(err, identity.ErrInvalid) {
		t.Fatal("implicit initial revision accepted", err)
	}
	if _, err := runFixtureExpectedBootstrapCommand(t, input(0, 4, anchor, root, now.Add(-time.Hour))); !errors.Is(err, enrollment.ErrDenied) {
		t.Fatal("expired descriptor accepted", err)
	}

	for range 2 {
		got, err := runFixtureExpectedBootstrapCommand(t, first)
		want := localTrialExpectedBootstrapReceipt{SchemaVersion: 1, State: "expected", RegistryRevision: 1, DescriptorRevision: 4}
		if err != nil || got != want {
			t.Fatal("first association/retry receipt", err)
		}
	}
	check := func(revision, actions int64) {
		t.Helper()
		var gotRev, gotActions int64
		var hash, auditedHash string
		if err := db.QueryRow(`SELECT registry_revision, profile_hash,
 (SELECT count(*) FROM catalog_audit a WHERE a.target=$1 AND a.action=$2),
 (SELECT after_hash FROM catalog_audit a WHERE a.target=$1 AND a.action=$2 ORDER BY a.id DESC LIMIT 1)
 FROM managed_local_trial_expected_bootstraps WHERE device=$1`, device, expectedBootstrapAudit).Scan(&gotRev, &hash, &gotActions, &auditedHash); err != nil ||
			gotRev != revision || actions != gotActions || !expectedBootstrapDigest.MatchString(hash) || hash != auditedHash {
			t.Fatal("registry and digest-only audit diverged", err)
		}
	}
	check(1, 1)
	for _, role := range []string{"syn443_identity_api", "syn443_identity_publisher", "syn443_control_api", "syn443_source_worker"} {
		var access bool
		if err := db.QueryRow(`SELECT has_table_privilege($1,'public.managed_local_trial_expected_bootstraps','SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')`, role).Scan(&access); err != nil || access {
			t.Fatal("runtime role gained access to owner registry", err)
		}
	}
	nonOwner, err := url.Parse(os.Getenv("SYN443_TEST_DATABASE"))
	if err != nil {
		t.Fatal(err)
	}
	nonOwner.Path = "/" + database
	otherLogin, err := sql.Open("pgx", nonOwner.String())
	if err != nil {
		t.Fatal(err)
	}
	defer otherLogin.Close()
	if _, err := putLocalTrialExpectedBootstrap(t.Context(), otherLogin, input(1, 5, anchor, root, now)); !errors.Is(err, enrollment.ErrDenied) {
		t.Fatal("privileged login that does not own this database could write", err)
	}
	if _, err := runFixtureExpectedBootstrapCommand(t, input(1, 5, otherAnchor, otherRoot, now)); !errors.Is(err, enrollment.ErrDenied) {
		t.Fatal("same-epoch foreign root replaced the anchor", err)
	}
	if _, err := runFixtureExpectedBootstrapCommand(t, input(0, 5, anchor, root, now)); !errors.Is(err, enrollment.ErrConflict) {
		t.Fatal("changed record accepted with stale registry revision", err)
	}
	if _, err := runFixtureExpectedBootstrapCommand(t, input(1, 4, anchor, root, now)); !errors.Is(err, enrollment.ErrConflict) {
		t.Fatal("equal descriptor floor was allowed to increment registry revision", err)
	}

	if _, err := db.Exec(`GRANT SELECT(descriptor) ON managed_local_trial_expected_bootstraps TO syn443_identity_api`); err != nil {
		t.Fatal(err)
	}
	if _, err := runFixtureExpectedBootstrapCommand(t, input(1, 5, anchor, root, now)); !errors.Is(err, enrollment.ErrDenied) {
		t.Fatal("owner command accepted a broadened runtime role", err)
	}
	if _, err := db.Exec(`REVOKE SELECT(descriptor) ON managed_local_trial_expected_bootstraps FROM syn443_identity_api`); err != nil {
		t.Fatal(err)
	}

	if _, err := db.Exec(`ALTER TABLE catalog_audit ADD CONSTRAINT denied_fixture_audit
 CHECK(action <> 'configuration.local-trial.bootstrap.expected') NOT VALID`); err != nil {
		t.Fatal(err)
	}
	if _, err := runFixtureExpectedBootstrapCommand(t, input(1, 5, anchor, root, now)); !errors.Is(err, enrollment.ErrUnavailable) {
		t.Fatal("late audit failure was accepted", err)
	}
	check(1, 1)
	if _, err := db.Exec(`ALTER TABLE catalog_audit DROP CONSTRAINT denied_fixture_audit`); err != nil {
		t.Fatal(err)
	}

	candidates := []localTrialExpectedBootstrapInput{input(1, 5, anchor, root, now), input(1, 6, anchor, root, now)}
	outcomes := make(chan error, len(candidates))
	for _, v := range candidates {
		go func() {
			_, err := putLocalTrialExpectedBootstrap(t.Context(), db, v)
			outcomes <- err
		}()
	}
	winners := 0
	for range candidates {
		switch err := <-outcomes; {
		case err == nil:
			winners++
		case errors.Is(err, enrollment.ErrConflict):
		default:
			t.Fatal("unexpected concurrent owner result", err)
		}
	}
	if winners != 1 {
		t.Fatal("concurrent writes did not share one compare-and-set winner")
	}
	check(2, 2)
	for _, phase := range []string{"registry", "audit"} {
		t.Run("expiry_while_waiting_on_"+phase, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 7*time.Second)
			defer cancel()
			hold, err := db.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer hold.Rollback()
			query := "%managed_local_trial_expected_bootstraps%FOR UPDATE%"
			if phase == "registry" {
				_, err = hold.ExecContext(ctx, `SELECT device FROM managed_local_trial_expected_bootstraps WHERE device=$1 FOR UPDATE`, device)
			} else {
				query = "%INSERT INTO public.catalog_audit%"
				_, err = hold.ExecContext(ctx, `LOCK TABLE catalog_audit IN SHARE MODE`)
			}
			if err != nil {
				t.Fatal("establish the selected database blocker", err)
			}

			var pid int
			var start time.Time
			if err = hold.QueryRowContext(ctx, `SELECT pg_backend_pid(),clock_timestamp()`).Scan(&pid, &start); err != nil {
				t.Fatal(err)
			}
			expiry := start.Add(4 * time.Second).Truncate(time.Second)
			candidate := input(2, 7, anchor, root, start, expiry)
			done := make(chan error, 1)
			go func() {
				_, err := putLocalTrialExpectedBootstrap(ctx, db, candidate)
				done <- err
			}()
			observedBy := time.Now().Add(2 * time.Second)
			for {
				var waiting bool
				err := db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity
 WHERE datname=current_database() AND $1=ANY(pg_blocking_pids(pid))
 AND query LIKE $2 AND clock_timestamp()<to_timestamp($3::bigint))`, pid, query, expiry.Unix()).Scan(&waiting)
				if err != nil {
					t.Fatal("inspect the exact waiting statement", err)
				}
				if waiting {
					break
				}
				if time.Now().After(observedBy) {
					t.Fatal("the intended statement did not wait before descriptor expiry")
				}
				time.Sleep(10 * time.Millisecond)
			}
			if _, err = hold.ExecContext(ctx, `SELECT pg_sleep(greatest(0,$1::bigint-extract(epoch FROM clock_timestamp())+0.025)::double precision)`, expiry.Unix()); err != nil {
				t.Fatal(err)
			}
			if err = hold.Commit(); err != nil {
				t.Fatal(err)
			}
			select {
			case err := <-done:
				if !errors.Is(err, enrollment.ErrDenied) {
					t.Fatal("expired descriptor survived contention", err)
				}
			case <-ctx.Done():
				t.Fatal("contended command did not finish when its lock was released")
			}
		})
		check(2, 2)
	}
	if _, err := db.Exec(`UPDATE identity_devices SET active=false WHERE id=$1`, device); err != nil {
		t.Fatal(err)
	}
	if _, err := runFixtureExpectedBootstrapCommand(t, input(2, 7, anchor, root, now)); !errors.Is(err, enrollment.ErrDenied) {
		t.Fatal("inactive enrolled device was allowed to change expected bootstrap", err)
	}
	check(2, 2)
}
