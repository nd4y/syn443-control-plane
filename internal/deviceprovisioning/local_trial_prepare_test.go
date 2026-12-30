package deviceprovisioning

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
)

type preparationStub struct {
	next  func(context.Context, LocalTrialPreparation, time.Time) error
	calls int
}

func (s *preparationStub) PrepareLocalTrial(ctx context.Context, p LocalTrialPreparation, at time.Time) error {
	s.calls++
	if s.next == nil {
		return nil
	}
	return s.next(ctx, p, at)
}

type nonPointerStage int

func (nonPointerStage) PrepareLocalTrial(context.Context, LocalTrialPreparation, time.Time) error {
	return nil
}

func TestLocalTrialPreparationRequiresDistinctInstalledOwners(t *testing.T) {
	a, b := &preparationStub{}, &preparationStub{}
	var empty *preparationStub
	for _, stage := range []LocalTrialPreparationStage{nil, empty, a, nonPointerStage(1)} {
		if distinctTrialStages(a, stage) || distinctTrialStages(stage, a) {
			t.Fatal("invalid owner pair")
		}
	}
	c := &ConfigurationControl{}
	if !distinctTrialStages(a, b) || c.InstallLocalTrialPreparation(a, b) == nil || c.localTrialPreparation != nil ||
		(*ConfigurationControl)(nil).InstallLocalTrialPreparation(a, b) == nil {
		t.Fatal("preflight missing")
	}
	marker := identity.Hash([]byte("disposable fixture"))
	for _, v := range []any{LocalTrialPreparation{AdmissionID: marker, ApprovalHash: marker, PermitHash: marker, Epoch: 12, UntilMs: 60000},
		trialPreparationFence{actor: marker, device: marker}, trialAuditState{approval: marker, permit: marker}} {
		raw, err := json.Marshal(v)
		if err != nil || string(raw) != "{}" || strings.Contains(fmt.Sprintf("%+v %#v", v, v), marker) {
			t.Fatal("internal values disclosed")
		}
	}
}

func TestLocalTrialPreparationDropsCredentialsAndPropagatesCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		type credential struct{}
		at := time.Now()
		parent, cancel := context.WithTimeout(context.WithValue(t.Context(), credential{}, true), 2*time.Second)
		defer cancel()
		req := LocalTrialPreparation{AdmissionID: identity.Hash([]byte("confirmed")), Epoch: 7, UntilMs: at.UnixMilli() + 60000}
		var received context.Context
		stage := &preparationStub{next: func(ctx context.Context, p LocalTrialPreparation, now time.Time) error {
			received = ctx
			until, ok := ctx.Deadline()
			if !ok || !until.Equal(at.Add(2*time.Second)) || ctx.Value(credential{}) != nil || ctx.Err() != nil || p != req || now != at {
				t.Fatal("owner boundary")
			}
			cancel()
			<-ctx.Done()
			return nil
		}}
		if runLocalTrialStage(parent, stage, req, at) != enrollment.ErrUnavailable || received == nil || received.Err() != context.Canceled ||
			runLocalTrialStage(parent, stage, req, at) == nil || stage.calls != 1 {
			t.Fatal("late success or second dispatch")
		}
	})
}

func TestLocalTrialPreparationRejectsLateSuccessAndOwnerDetails(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, test := range []struct{ remaining, cutoff int64 }{{1, 1}, {850, 850}, {60000, 9000}} {
			at := time.Now()
			job := LocalTrialPreparation{AdmissionID: identity.Hash([]byte("admission")), Epoch: 7, UntilMs: at.UnixMilli() + test.remaining}
			stage := &preparationStub{next: func(ctx context.Context, p LocalTrialPreparation, now time.Time) error {
				<-ctx.Done()
				return nil
			}}
			if runLocalTrialStage(t.Context(), stage, job, at) != enrollment.ErrUnavailable || time.Since(at) != time.Duration(test.cutoff)*time.Millisecond || stage.calls != 1 {
				t.Fatal("deadline exceeded or late result accepted")
			}
			job.UntilMs = at.UnixMilli()
			if runLocalTrialStage(t.Context(), stage, job, at) == nil || stage.calls != 1 {
				t.Fatal("expired owner request")
			}
		}
		var executed context.Context
		at := time.Now()
		job := LocalTrialPreparation{AdmissionID: identity.Hash([]byte("admission")), Epoch: 7, UntilMs: at.UnixMilli() + 4000}
		s := &preparationStub{next: func(ctx context.Context, _ LocalTrialPreparation, _ time.Time) error {
			executed = ctx
			return errors.New("owner-only detail")
		}}
		if runLocalTrialStage(t.Context(), s, job, at) != enrollment.ErrUnavailable || executed == nil || executed.Err() != context.Canceled {
			t.Fatal("owner error or context escaped")
		}
		s.next = nil
		if runLocalTrialStage(t.Context(), s, job, at) != nil || s.calls != 2 {
			t.Fatal("on-time response")
		}
	})
}
