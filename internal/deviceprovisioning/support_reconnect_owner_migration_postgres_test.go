//go:build postgres

package deviceprovisioning

import (
	"bytes"
	"testing"
	"time"
)

func TestReconnectOwnerConfigurationMigrationPreservesIssuedPermitAndRuntimeDenials(t *testing.T) {
	f := newReconnectPolicyFixture(t)
	f.approve(t)
	if issued, err := f.worker.RunOnce(t.Context(), f.at.Add(time.Second)); err != nil || !issued {
		t.Fatal("prepare the first restricted permit", err)
	}
	var first []byte
	if err := fixtureOwner.QueryRow(`SELECT permit FROM managed_support_reconnect_permits WHERE command_id=$1`, f.view.CommandID).Scan(&first); err != nil {
		t.Fatal("read the first permit with the synthetic owner", err)
	}
	tx, err := fixtureOwner.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`GRANT SELECT(permit) ON public.managed_support_reconnect_permits TO syn443_source_worker`); err != nil {
		t.Fatal("seed a synthetic stale column grant", err)
	}
	for _, migration := range []string{ConfigurationSchema, ConfigurationRoles} {
		if _, err := tx.ExecContext(t.Context(), migration); err != nil {
			t.Fatal("repeat the normal owner configuration upgrade", err)
		}
	}
	var current []byte
	if err := tx.QueryRow(`SELECT permit FROM public.managed_support_reconnect_permits WHERE command_id=$1`, f.view.CommandID).Scan(&current); err != nil ||
		!bytes.Equal(first, current) {
		t.Fatal("configuration upgrade failed to preserve the original permit", err)
	}
	for _, role := range []string{"syn443_control_api", "syn443_identity_api", "syn443_identity_publisher", "syn443_source_worker"} {
		for _, table := range []string{"commands", "permits", "results", "admissions", "admission_proofs", "approvals"} {
			var raw bool
			if err := tx.QueryRow(`SELECT has_any_column_privilege($1::name,$2::text,'SELECT,INSERT,UPDATE,REFERENCES')`,
				role, "public.managed_support_reconnect_"+table).Scan(&raw); err != nil || raw {
				t.Fatal("runtime role received raw reconnect columns", role, table, err)
			}
		}
	}
	var control, config, device, devicePrivate, foreignConfig, foreignDevice bool
	if err := tx.QueryRow(`SELECT
	 has_function_privilege('syn443_control_api','public.managed_support_reconnect_admit(text,text,text,text,integer,bigint,bigint,bytea,bytea,bigint,bigint)','EXECUTE'),
	 has_function_privilege('syn443_identity_publisher','public.managed_support_reconnect_config_candidates(bigint,bigint)','EXECUTE'),
	 has_function_privilege('syn443_identity_api','public.managed_support_reconnect_device_candidate(text,text,text,text,bigint,bigint)','EXECUTE'),
	 has_function_privilege('syn443_identity_api','public.managed_support_reconnect_device_scope(text,text,text,text,bigint,bigint)','EXECUTE'),
	 has_function_privilege('syn443_source_worker','public.managed_support_reconnect_config_candidates(bigint,bigint)','EXECUTE'),
	 has_function_privilege('syn443_identity_publisher','public.managed_support_reconnect_device_candidate(text,text,text,text,bigint,bigint)','EXECUTE')`).Scan(
		&control, &config, &device, &devicePrivate, &foreignConfig, &foreignDevice); err != nil ||
		!control || !config || !device || devicePrivate || foreignConfig || foreignDevice {
		t.Fatal("configuration role installation changed the restricted execution boundary", err)
	}
}
