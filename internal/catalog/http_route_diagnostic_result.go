package catalog

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/nd4y/syn443-control-plane/internal/supportdiagnostic/contract"
)

var ErrRouteResultAuthentication = errors.New("route_result_authentication_required")
var routeResultRequestID = regexp.MustCompile(`^[A-Za-z0-9_-]{24,128}$`)

const routeResultMaxBody = 4096

// RouteDiagnosticResultRelease is synchronous and valid only while the reader's
// final locks, context and deadline remain live. It must not retain metadata or
// recursively access the locked custody. Audit means attempt, not delivery.
type RouteDiagnosticResultRelease func(context.Context, contract.RetainedResultView, time.Time) error

// RouteDiagnosticResultEndpoint authenticates/consumes the fixed body itself.
// It must not be installed as ExternalAction or after ConsumeAdminProof.
type RouteDiagnosticResultEndpoint interface {
	CheckRouteDiagnosticResultTransport(context.Context, string, string) error
	DeliverRouteDiagnosticResult(context.Context, string, string, []byte, time.Time, RouteDiagnosticResultRelease) error
}

// InstallRouteDiagnosticResult is an explicit private pre-serve opt-in. No
// production startup calls it. A missing backend is an ordinary hidden route.
func (a *API) InstallRouteDiagnosticResult(ctx context.Context, reader RouteDiagnosticResultEndpoint) error {
	if a == nil || reader == nil || ctx == nil || ctx.Err() != nil || a.Clock == nil || a.Store == nil || a.Verifier == nil {
		return ErrDenied
	}
	bounded, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if reader.CheckRouteDiagnosticResultTransport(bounded, a.Origin, a.AssuranceACR) != nil || bounded.Err() != nil {
		return ErrDenied
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.routeResult != nil || a.routeResultStarted {
		return ErrDenied
	}
	a.routeResult = reader
	return nil
}

func decodeRouteResultEnvelope(raw []byte) (contract.ResultReadRequest, error) {
	var envelope Action
	if len(raw) > routeResultMaxBody || len(raw) < 2 {
		return contract.ResultReadRequest{}, ErrInvalid
	}
	canonical, err := policy.Canonical(raw)
	if err != nil || !bytes.Equal(canonical, raw) || identity.DecodeConfiguration(raw, &envelope) != nil ||
		envelope.Version != 1 || envelope.Action != contract.ReadResultGrant || !routeResultRequestID.MatchString(envelope.RequestID) {
		return contract.ResultReadRequest{}, ErrInvalid
	}
	value, err := contract.DecodeResultReadRequest(envelope.Payload)
	if err != nil {
		return contract.ResultReadRequest{}, ErrInvalid
	}
	return value, nil
}

func routeResultHTTPFailure(w http.ResponseWriter, err error) {
	if errors.Is(err, ErrRouteResultAuthentication) {
		w.Header().Set("WWW-Authenticate", `DPoP error="invalid_token"`)
		w.WriteHeader(http.StatusUnauthorized)
		json.NewEncoder(w).Encode(map[string]string{"code": "route_result_authentication_required"})
		return
	}
	apiFailure(w, err)
}

func (a *API) serveRouteDiagnosticResult(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Type", "application/json")
	a.mu.Lock()
	reader := a.routeResult
	a.mu.Unlock()
	// Match existing private handlers: wrong methods are hidden with 404, not 405.
	if reader == nil || r.Method != http.MethodPost || r.URL.Path != contract.ResultReadPath || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.Fragment != "" {
		http.NotFound(w, r)
		return
	}
	if len(r.Header.Values("Origin")) != 0 || len(r.Header.Values("Range")) != 0 || len(r.Header.Values("Content-Encoding")) != 0 || len(r.TransferEncoding) != 0 ||
		len(r.Header.Values("Content-Type")) != 1 || r.Header.Get("Content-Type") != "application/json" {
		apiFailure(w, ErrInvalid)
		return
	}
	token := strings.TrimPrefix(r.Header.Get("Authorization"), "DPoP ")
	proof := r.Header.Get("DPoP")
	if len(r.Header.Values("Authorization")) != 1 || len(r.Header.Values("DPoP")) != 1 || token == r.Header.Get("Authorization") || len(token) < 24 || len(token) > 16384 || len(proof) < 16 || len(proof) > 16384 {
		routeResultHTTPFailure(w, ErrRouteResultAuthentication)
		return
	}
	if r.ContentLength > routeResultMaxBody {
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		json.NewEncoder(w).Encode(map[string]string{"code": "catalog_invalid"})
		return
	}
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil || !a.admit(ip, a.Clock()) {
		apiFailure(w, ErrQuota)
		return
	}
	select {
	case a.normalSlots <- struct{}{}:
		defer func() { <-a.normalSlots }()
	default:
		apiFailure(w, ErrUnavailable)
		return
	}
	select {
	case a.slots <- struct{}{}:
		defer func() { <-a.slots }()
	default:
		apiFailure(w, ErrUnavailable)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	wall, started := a.Clock(), time.Now()
	if wall.Before(time.UnixMilli(1)) || wall.After(time.UnixMilli(contract.MaxInteger-5000)) {
		apiFailure(w, ErrDenied)
		return
	}
	control := http.NewResponseController(w)
	deadline, _ := ctx.Deadline()
	if control.SetReadDeadline(deadline) != nil {
		apiFailure(w, ErrUnavailable)
		return
	}
	defer control.SetReadDeadline(time.Time{})
	raw, err := io.ReadAll(io.LimitReader(r.Body, routeResultMaxBody+1))
	defer clear(raw)
	if len(raw) > routeResultMaxBody {
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		json.NewEncoder(w).Encode(map[string]string{"code": "catalog_invalid"})
		return
	}
	if err != nil {
		if errors.Is(err, io.ErrUnexpectedEOF) {
			apiFailure(w, ErrInvalid)
		} else {
			apiFailure(w, ErrUnavailable)
		}
		return
	}
	if int64(len(raw)) != r.ContentLength {
		apiFailure(w, ErrInvalid)
		return
	}
	request, err := decodeRouteResultEnvelope(raw)
	if err != nil {
		apiFailure(w, ErrInvalid)
		return
	}
	// Keep the existing durable Control clock floor, plus the entire body/queue
	// elapsed time. A backwards wall/future floor never adopts a future timestamp.
	now := wall.Add(time.Since(started))
	floor, err := a.Store.Now(ctx, now)
	if err != nil {
		apiFailure(w, ErrUnavailable)
		return
	}
	if floor.Unix() != now.Unix() {
		apiFailure(w, ErrDenied)
		return
	}
	now = wall.Add(time.Since(started))
	wrote := false
	err = reader.DeliverRouteDiagnosticResult(ctx, token, proof, raw, now, func(delivery context.Context, view contract.RetainedResultView, until time.Time) error {
		return writeRouteResult(w, delivery, view, request, until, &wrote)
	})
	if wrote {
		return
	}
	if err == nil {
		err = ErrUnavailable
	}
	routeResultHTTPFailure(w, err)
}

func writeRouteResult(w http.ResponseWriter, ctx context.Context, view contract.RetainedResultView, request contract.ResultReadRequest, deadline time.Time, wrote *bool) error {
	if wrote == nil || *wrote || ctx == nil || ctx.Err() != nil || request.Validate() != nil || view.Validate() != nil || view.TargetDevice != request.TargetDevice || view.CommandID != request.CommandID {
		return ErrUnavailable
	}
	outer, ok := ctx.Deadline()
	if !ok || deadline.IsZero() || deadline.After(outer) || !time.Now().Before(deadline) {
		return ErrUnavailable
	}
	raw, err := json.Marshal(view)
	if err != nil || len(raw) > routeResultMaxBody {
		return ErrUnavailable
	}
	raw, err = policy.Canonical(raw)
	if err != nil {
		return ErrUnavailable
	}
	control := http.NewResponseController(w)
	if control.SetWriteDeadline(deadline) != nil || ctx.Err() != nil || !time.Now().Before(deadline) {
		return ErrUnavailable
	}
	remaining := min(contract.MaxResultReadBudgetMs, time.Until(deadline).Milliseconds())
	if remaining < 1 {
		return ErrUnavailable
	}
	w.Header().Set(contract.ResultReadBudgetHeader, contract.ResultReadBudgetPrefix+strconv.FormatInt(remaining, 10))
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(raw)))
	*wrote = true
	n, err := w.Write(raw)
	if err != nil {
		return err
	}
	if n != len(raw) {
		return io.ErrShortWrite
	}
	if ctx.Err() != nil || !time.Now().Before(deadline) {
		return ErrUnavailable
	}
	return control.Flush()
}
