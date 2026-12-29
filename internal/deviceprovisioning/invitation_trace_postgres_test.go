//go:build postgres

package deviceprovisioning

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
)

// A fixture may have several nested t.Helper calls. Use one scope per
// operation. Never retain SQL, driver messages, parameters or role names.
type invitationProbeKey struct{}
type invitationProbe struct {
	mu       sync.Mutex
	category string
}

type invitationQueryTrace struct{}

func (invitationQueryTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryStartData) context.Context {
	return ctx
}

func (invitationQueryTrace) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryEndData) {
	if data.Err == nil {
		return
	}
	probe, _ := ctx.Value(invitationProbeKey{}).(*invitationProbe)
	if probe == nil {
		return
	}
	probe.mu.Lock()
	defer probe.mu.Unlock()
	if probe.category == "" {
		probe.category = invitationSQLCategory(data.Err)
	}
}

func invitationSQLCategory(err error) string {
	if errors.Is(err, context.DeadlineExceeded) {
		return "deadline"
	}
	if errors.Is(err, context.Canceled) {
		return "cancelled"
	}
	var state *pgconn.PgError
	if errors.As(err, &state) {
		switch state.Code {
		case "40001":
			return "serialization"
		case "40P01":
			return "deadlock"
		case "55P03":
			return "lock"
		case "57014":
			return "statement_cancelled"
		case "42501":
			return "permission"
		case "23503", "23505", "23514", "23502":
			return "constraint"
		case "08006", "08003", "08001", "57P01":
			return "connection"
		case "P0001":
			return "trigger"
		default:
			return "other_sql"
		}
	}
	return "client"
}

func invitationStage(ctx context.Context) context.Context {
	return context.WithValue(ctx, invitationProbeKey{}, new(invitationProbe))
}

func invitationStageResult(ctx context.Context, stage string, err error) string {
	if !errors.Is(err, invitation.ErrUnavailable) {
		return ""
	}
	switch stage {
	case "invite.issue", "invite.approve", "claim", "prepare", "ready":
	default:
		stage = "other"
	}
	category := "unclassified"
	if probe, _ := ctx.Value(invitationProbeKey{}).(*invitationProbe); probe != nil {
		probe.mu.Lock()
		defer probe.mu.Unlock()
		if probe.category != "" {
			category = probe.category
		}
	}
	return "invitation_fixture stage=" + stage + " category=" + category
}

func observeInvitationStage(t *testing.T, ctx context.Context, stage string, err error) {
	t.Helper()
	if label := invitationStageResult(ctx, stage, err); label != "" {
		t.Log(label)
	}
}

func TestSQLInvitationFixtureObservationsKeepOnlyStageAndFirstCategory(t *testing.T) {
	trace := invitationQueryTrace{}
	fresh := func() context.Context {
		return trace.TraceQueryStart(invitationStage(t.Context()), nil, pgx.TraceQueryStartData{
			SQL: "synthetic statement", Args: []any{"synthetic argument"},
		})
	}
	for code, want := range map[string]string{
		"40001": "serialization", "40P01": "deadlock", "55P03": "lock", "57014": "statement_cancelled",
		"23503": "constraint", "23505": "constraint", "23514": "constraint", "23502": "constraint",
		"08006": "connection", "08003": "connection", "08001": "connection", "57P01": "connection",
		"42501": "permission", "P0001": "trigger", "unlisted": "other_sql",
	} {
		ctx := fresh()
		trace.TraceQueryEnd(ctx, nil, pgx.TraceQueryEndData{})
		trace.TraceQueryEnd(ctx, nil, pgx.TraceQueryEndData{Err: &pgconn.PgError{
			Code: code, Message: "synthetic driver message", Detail: "synthetic detail",
		}})
		trace.TraceQueryEnd(ctx, nil, pgx.TraceQueryEndData{Err: context.Canceled})
		if invitationStageResult(ctx, "invite.approve", invitation.ErrUnavailable) != "invitation_fixture stage=invite.approve category="+want ||
			invitationStageResult(ctx, "synthetic identifier", invitation.ErrUnavailable) != "invitation_fixture stage=other category="+want ||
			invitationStageResult(ctx, "invite.issue", invitation.ErrDenied) != "" {
			t.Fatal("unexpected invitation observation")
		}
	}
	ctx := fresh()
	trace.TraceQueryEnd(t.Context(), nil, pgx.TraceQueryEndData{Err: context.Canceled})
	if invitationStageResult(ctx, "ready", invitation.ErrUnavailable) != "invitation_fixture stage=ready category=unclassified" ||
		invitationSQLCategory(context.DeadlineExceeded) != "deadline" ||
		invitationSQLCategory(context.Canceled) != "cancelled" ||
		invitationSQLCategory(errors.New("synthetic private value")) != "client" {
		t.Fatal("trace escaped its operation")
	}
}
