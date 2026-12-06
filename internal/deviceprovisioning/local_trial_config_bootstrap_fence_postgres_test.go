//go:build postgres

package deviceprovisioning

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/localtrial"
)

type configBootstrapBaseFixture struct {
	admission LocalTrialConfigAdmission
	lockError error
}

func (f *configBootstrapBaseFixture) Capture(_ context.Context, id string, _ time.Time) (LocalTrialConfigAdmission, error) {
	if id != f.admission.ID {
		return LocalTrialConfigAdmission{}, enrollment.ErrDenied
	}
	return f.admission, nil
}

func (f *configBootstrapBaseFixture) LockExact(context.Context, *sql.Tx, LocalTrialConfigAdmission, time.Time) error {
	return f.lockError
}

func TestLocalTrialConfigBootstrapFenceRequiresExactCurrentV2(t *testing.T) {
	const call = `SELECT public.managed_local_trial_config_bootstrap_fence($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`
	for _, name := range []string{"v1", "v2"} {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			f := newTrialAdmissionFixture(t)
			for _, definition := range LocalTrialConfigBootstrapFenceOwnerDefinitions() {
				if _, err := fixtureOwner.ExecContext(ctx, definition); err != nil {
					t.Fatal("install optional CONFIG fence", err)
				}
			}
			profile, _ := seedTrialBootstrapWitnessProfile(t, f, f.now())
			if name == "v1" {
				f.witness(t)
			} else {
				if err := f.device.InstallLocalTrialBootstrapWitness(ctx, f.epoch); err != nil {
					t.Fatal("install v2 witness fixture", err)
				}
				body := trialBootstrapWitnessBody(t, f, profile)
				f.request.WitnessID = readTrialBootstrapWitnessReply(t, f.deviceCall(t, http.MethodPost, trialWitnessPath, body, f.n.f.phone, true), 2).WitnessID
			}
			first := trialAdmissionView(t, f.call(t))
			store, err := enrollment.NewStore(fixtureSigner, bytes.Repeat([]byte{91}, 32))
			if err != nil {
				t.Fatal(err)
			}
			m, err := readAuthenticatedLocalTrialAdmission(ctx, store, f.control.Verifier, f.epoch, f.control.Origin,
				f.control.AssuranceACR, first.AdmissionID, f.now())
			if err != nil {
				t.Fatal("verify original admission receipt", err)
			}
			service, ok := profile["serviceAuthority"].(string)
			if !ok || m.until <= f.now().Add(10*time.Second).UnixMilli() {
				t.Fatal("fixture lacks a current bootstrap profile")
			}
			a := LocalTrialConfigAdmission{ID: m.admission, Actor: m.actor, TrialUntilMs: m.until - 5000,
				Binding: localtrial.CurrentBinding{TrialID: m.trial, OwnDevice: m.device, KeyThumbprint: m.key,
					ServiceAuthority: service, SecurityEpoch: m.epoch, TrialAuthorityUntilMs: m.until}}
			base := &configBootstrapBaseFixture{admission: a}
			authority, err := NewLocalTrialConfigBootstrapAuthority(ctx, fixtureSigner, base)
			if err != nil {
				t.Fatal("restricted CONFIG authority setup", err)
			}
			if captured, err := authority.Capture(ctx, a.ID, f.now()); err != nil || captured != a {
				t.Fatal("bootstrap fence changed the base capture", err)
			}
			locked := func(input LocalTrialConfigAdmission, anchor time.Time) error {
				t.Helper()
				tx, err := fixtureSigner.BeginTx(ctx, nil)
				if err != nil {
					t.Fatal(err)
				}
				defer tx.Rollback()
				return authority.LockExact(ctx, tx, input, anchor)
			}
			if name == "v1" {
				if err := locked(a, f.now()); !errors.Is(err, enrollment.ErrDenied) {
					t.Fatal("v1 admission satisfied the installed-bootstrap fence", err)
				}
				return
			}

			base.lockError = enrollment.ErrConflict
			if err := locked(a, f.now()); !errors.Is(err, enrollment.ErrConflict) {
				t.Fatal("bootstrap fence bypassed independent authority", err)
			}
			base.lockError = nil
			before := trialLineageRow(t, a.ID)
			tx, err := fixtureSigner.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			anchor := f.now()
			for range 2 {
				if err := authority.LockExact(ctx, tx, a, anchor); err != nil {
					t.Fatal("exact current v2 CONFIG fence", err)
				}
			}
			var rev int64
			var state interface{ SQLState() string }
			err = fixtureOwner.QueryRowContext(ctx, `SELECT registry_revision FROM public.managed_local_trial_expected_bootstraps WHERE device=$1 FOR UPDATE NOWAIT`, m.device).Scan(&rev)
			if !errors.As(err, &state) || state.SQLState() != "55P03" {
				t.Fatal("profile could be replaced during the CONFIG transaction", err)
			}
			if err := tx.Commit(); err != nil {
				t.Fatal(err)
			}
			foreign := identity.Hash([]byte("synthetic different binding"))
			for field, change := range map[string]func(*LocalTrialConfigAdmission){
				"actor":     func(v *LocalTrialConfigAdmission) { v.Actor = foreign },
				"trial":     func(v *LocalTrialConfigAdmission) { v.Binding.TrialID = foreign },
				"device":    func(v *LocalTrialConfigAdmission) { v.Binding.OwnDevice = foreign },
				"key":       func(v *LocalTrialConfigAdmission) { v.Binding.KeyThumbprint = foreign },
				"authority": func(v *LocalTrialConfigAdmission) { v.Binding.ServiceAuthority = foreign },
				"epoch":     func(v *LocalTrialConfigAdmission) { v.Binding.SecurityEpoch++ },
				"cutoff":    func(v *LocalTrialConfigAdmission) { v.Binding.TrialAuthorityUntilMs++ },
				"deadline":  func(v *LocalTrialConfigAdmission) { v.TrialUntilMs = m.until },
			} {
				changed := a
				change(&changed)
				if err := locked(changed, f.now()); !errors.Is(err, enrollment.ErrDenied) {
					t.Fatal("CONFIG accepted a changed", field, err)
				}
			}
			if err := locked(a, time.UnixMilli(a.TrialUntilMs)); !errors.Is(err, enrollment.ErrDenied) {
				t.Fatal("CONFIG accepted the exclusive deadline", err)
			}
			for _, db := range []*sql.DB{fixtureOwner, fixtureControl, fixtureDevice, fixtureSourceWorker} {
				var current bool
				if err := db.QueryRowContext(ctx, call, a.ID, m.actor, m.trial, m.device, m.key, service,
					m.epoch, m.until, a.TrialUntilMs, f.now().UnixMilli()).Scan(&current); err == nil || current {
					t.Fatal("unexpected role allowed to check installed bootstrap")
				}
			}
			if _, err := fixtureOwner.ExecContext(ctx, `UPDATE public.managed_local_trial_expected_bootstraps SET registry_revision=2 WHERE device=$1`, m.device); err != nil {
				t.Fatal("replace disposable owner registry", err)
			}
			if err := locked(a, f.now()); !errors.Is(err, enrollment.ErrDenied) {
				t.Fatal("CONFIG accepted a replaced owner registry", err)
			}
			if !bytes.Equal(before, trialLineageRow(t, a.ID)) {
				t.Fatal("the CONFIG check modified the first admission")
			}
		})
	}
}
