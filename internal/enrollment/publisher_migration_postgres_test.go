//go:build postgres

package enrollment

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestConfigurationCanaryIsolatesLegacyDevicesAndFencesStalePublishers(t *testing.T) {
	f := newFixture(t, 2)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	a, _, _ := f.register(t, key(t))
	b, _, _ := f.register(t, key(t))
	worker := f.publisher()
	worker.Configurations = fixtureConfigurationAuthority(func(context.Context, ConfigurationTarget, time.Time) (*PreparedConfiguration, error) {
		return nil, ErrConfigurationUnassigned
	})
	if err := worker.publish(ctx, a.DeviceID, f.now); err != nil {
		t.Fatal("strict mode should admit the identity pending a head", err)
	}
	check := func(id string, revision int64, source bool) {
		t.Helper()
		var got int64
		var managed bool
		if err := fixtureOwner.QueryRowContext(ctx, `SELECT revision,publication_source_revision>0 FROM identity_devices WHERE id=$1`, id).
			Scan(&got, &managed); err != nil || got != revision || managed != source {
			t.Fatal("unexpected signed publication origin", revision, source, got, managed, err)
		}
	}
	check(a.DeviceID, 0, false)
	worker.DeviceCanary = true
	for _, id := range []string{a.DeviceID, b.DeviceID} {
		if err := worker.publish(ctx, id, f.now); err != nil {
			t.Fatal("eligible classic device stopped renewing", err)
		}
		check(id, 1, false)
	}

	// Hold the row before the old mode is read and release only when the signer
	// has reached its final write lock. Promoting this row supersedes that work.
	owner, err := fixtureOwner.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Rollback()
	var blocker int
	if err = owner.QueryRowContext(ctx, `SELECT pg_backend_pid() FROM identity_devices WHERE id=$1 FOR UPDATE`, a.DeviceID).Scan(&blocker); err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() { result <- worker.publish(ctx, a.DeviceID, f.now.Add(time.Second)) }()
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	for waiting := false; !waiting; {
		if err := owner.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_stat_activity
 WHERE $1=ANY(pg_catalog.pg_blocking_pids(pid)))`, blocker).Scan(&waiting); err != nil {
			t.Fatal("read signer transaction contention", err)
		}
		if waiting {
			break
		}
		select {
		case err := <-result:
			t.Fatal("signer ignored the held device row", err)
		case <-ctx.Done():
			t.Fatal("signer did not reach its final write lock")
		case <-ticker.C:
		}
	}
	if _, err = owner.ExecContext(ctx, `UPDATE identity_devices SET managed_configuration_required=true WHERE id=$1`, a.DeviceID); err != nil {
		t.Fatal("promote under held identity row", err)
	}
	if err = owner.Commit(); err != nil {
		t.Fatal(err)
	}
	if err = <-result; !errors.Is(err, ErrConflict) {
		t.Fatal("classic publication escaped its pre-promotion snapshot", err)
	}
	check(a.DeviceID, 1, false)
	if err = worker.publish(ctx, a.DeviceID, f.now.Add(2*time.Second)); !errors.Is(err, ErrConfigurationUnassigned) {
		t.Fatal("missing managed head fell back to classic", err)
	}
	worker.Configurations = nil
	if err = worker.publish(ctx, a.DeviceID, f.now.Add(2*time.Second)); !errors.Is(err, ErrConfigurationUnassigned) {
		t.Fatal("disabled CONFIG fell back to classic", err)
	}
	if err = worker.publish(ctx, b.DeviceID, f.now.Add(2*time.Second)); err != nil {
		t.Fatal("another device on the same account lost its legacy authority", err)
	}
	check(b.DeviceID, 2, false)
	// Simulate the last write made by an older worker that signed a flat policy.
	_, err = fixturePublisher.ExecContext(ctx, `UPDATE identity_devices SET revision=revision+1,publication=$2,
 publication_source_policy_revision=0,publication_source_revision=0,publication_source_hash='' WHERE id=$1`,
		a.DeviceID, []byte("synthetic preceding format"))
	var state interface{ SQLState() string }
	if !errors.As(err, &state) || state.SQLState() != "42501" || !strings.Contains(err.Error(), "managed configuration publication required") {
		t.Fatal("old publisher was not rejected by SQL", err)
	}
	check(a.DeviceID, 1, false)
	if _, err = fixtureOwner.ExecContext(ctx, `UPDATE identity_devices SET managed_configuration_required=false WHERE id=$1`, a.DeviceID); err == nil {
		t.Fatal("owner could silently reset managed authority")
	}
	if _, err = fixtureAPI.ExecContext(ctx, `UPDATE identity_devices SET active=false WHERE id=$1`, a.DeviceID); err != nil {
		t.Fatal("promotion blocked legitimate revocation", err)
	}
	check(b.DeviceID, 2, false)
}
