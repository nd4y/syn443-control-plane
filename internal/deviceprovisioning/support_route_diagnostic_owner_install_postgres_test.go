//go:build postgres

package deviceprovisioning

import (
	"bytes"
	"net/http"
	"testing"
	"time"
)

func TestRouteDiagnosticOwnerReinstallPreservesExactRestrictedReplay(t *testing.T) {
	f := newRouteControlFixture(t)
	first := routeControlView(t, f.call(t, f.operation(), f.owner.request))
	before := f.snapshot(t)
	snapshot := func() string {
		t.Helper()
		var value string
		if err := fixtureOwner.QueryRow(`SELECT jsonb_build_array(to_jsonb(a),to_jsonb(d),to_jsonb(g),to_jsonb(i),
 (SELECT to_jsonb(p) FROM identity_policy_activation p WHERE p.device=d.id),
 (SELECT to_jsonb(c) FROM managed_support_route_diagnostic_commands c WHERE c.id=$3),
 (SELECT to_jsonb(s) FROM managed_support_route_diagnostic_admissions s WHERE s.command_id=$3))::text
 FROM identity_accounts a JOIN identity_devices d USING(owner),catalog_acl g,managed_support_route_diagnostic_incarnations i
 WHERE d.id=$1 AND g.actor=$2 AND g.action='support.route-diagnostic.request' AND g.target_kind='device' AND g.target_id=d.id
 AND (i.actor,i.action,i.target_kind,i.target_id)=(g.actor,g.action,g.target_kind,g.target_id)`, f.owner.request.TargetDevice, f.owner.base.actor, first.CommandID).Scan(&value); err != nil {
			t.Fatal("snapshot first custody and publication schedule", err)
		}
		return value
	}
	original := snapshot()
	for range 2 {
		tx, err := fixtureOwner.BeginTx(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, definition := range SupportRouteDiagnosticOwnerDefinitions() {
			if _, err = tx.ExecContext(t.Context(), definition); err != nil {
				_ = tx.Rollback()
				t.Fatal("explicit owner definitions", err)
			}
		}
		if err = tx.Commit(); err != nil {
			t.Fatal(err)
		}
		if snapshot() != original {
			t.Fatal("owner reinstall changed authority, activation, schedule or immutable lineage")
		}
		if after := f.snapshot(t); !sameRouteAdmission(before, after) || after.audits != before.audits {
			t.Fatal("owner reinstall changed first bytes or audit")
		}
	}
	f.now = time.UnixMilli(first.RequestedAtMs).Add(time.Second)
	retry := f.receipt(t, f.operation(), f.owner.request)
	if next := routeControlView(t, f.callReceipt(retry)); next != first {
		t.Fatal("reinstalled restricted backend renewed the original command")
	}
	after := f.snapshot(t)
	if !sameRouteAdmission(before, after) || !bytes.Equal(before.receipt, after.receipt) || after.audits != before.audits+1 || snapshot() != original {
		t.Fatal("exact authenticated retry changed first ciphertext, times or authority")
	}
	if reply := f.callReceipt(retry); reply.Code != http.StatusForbidden {
		t.Fatal("migration reset the original DPoP replay fence", reply.Code)
	}
	changed := f.owner.request
	changed.TTLSeconds++
	if reply := f.call(t, f.operation(), changed); reply.Code != http.StatusConflict {
		t.Fatal("migration adopted changed original request", reply.Code)
	}
	if last := f.snapshot(t); !sameRouteAdmission(after, last) || last.audits != after.audits {
		t.Fatal("denied replay retained a mutation")
	}
}
