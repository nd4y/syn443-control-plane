package chatweb

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/policy"
	"github.com/nd4y/syn443-control-plane/internal/supportdiagnostic/contract"
)

const routeResultConsolePath = "/control/route-diagnostic/result"
const routeResultRelayLimit = 4096
const routeResultRelayTimeout = 7 * time.Second

var errRouteResultRelay = errors.New("invalid_retained_result_relay")

func (s *Server) routeDiagnosticResultEnabled() bool {
	return s.config.ControlConsole && s.config.ControlSupportRouteDiagnosticResult && s.config.ReauthenticationACR != ""
}

// Decode only; the original canonical bytes are the proof and transport body.
// This action is deliberately absent from the generic Control dispatcher.
func decodeConsoleRouteResult(raw []byte) (contract.ResultReadRequest, error) {
	var envelope struct {
		Version   int             `json:"version"`
		Action    string          `json:"action"`
		RequestID string          `json:"requestId"`
		Payload   json.RawMessage `json:"payload"`
	}
	if len(raw) < 2 || len(raw) > routeResultRelayLimit {
		return contract.ResultReadRequest{}, errRouteResultRelay
	}
	canonical, err := policy.Canonical(raw)
	defer clear(canonical)
	defer func() { clear(envelope.Payload) }()
	if err != nil || !bytes.Equal(raw, canonical) ||
		identity.DecodeConfiguration(raw, &envelope) != nil || envelope.Version != 1 || envelope.Action != contract.ReadResultGrant || !supportConsoleRequestID.MatchString(envelope.RequestID) {
		return contract.ResultReadRequest{}, errRouteResultRelay
	}
	value, err := contract.DecodeResultReadRequest(envelope.Payload)
	if err != nil || value.Validate() != nil {
		return contract.ResultReadRequest{}, errRouteResultRelay
	}
	return value, nil
}

// dispatchStarted retains time.Now's monotonic component. Using start+budget
// shaves the entire round trip exactly once; now+budget would renew authority.
func retainedRouteHopDeadline(headers http.Header, dispatchStarted time.Time) (time.Time, error) {
	values := headers.Values(contract.ResultReadBudgetHeader)
	if len(values) != 1 || dispatchStarted.IsZero() {
		return time.Time{}, errRouteResultRelay
	}
	decimal, ok := strings.CutPrefix(values[0], contract.ResultReadBudgetPrefix)
	ms, err := strconv.ParseInt(decimal, 10, 64)
	if !ok || err != nil || ms < 1 || ms > contract.MaxResultReadBudgetMs || strconv.FormatInt(ms, 10) != decimal {
		return time.Time{}, errRouteResultRelay
	}
	return dispatchStarted.Add(time.Duration(ms) * time.Millisecond), nil
}

func (s *Server) retainedRouteSessionLive(id string, v *session) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sessions[id] == v && s.liveParentLocked(id)
}

func routeResultMFAChallenge(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusForbidden)
	reply(w, map[string]string{"code": "catalog_reauthentication_required"})
}

func (s *Server) relayRetainedRouteResult(w http.ResponseWriter, r *http.Request, id string, v *session) {
	w.Header().Del(contract.ResultReadBudgetHeader)
	if !s.routeDiagnosticResultEnabled() || r.URL.Path != routeResultConsolePath || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.Fragment != "" {
		fail(w, http.StatusNotFound)
		return
	}
	if len(r.Header.Values("Origin")) != 1 || len(r.Header.Values("X-Syn443-CSRF")) != 1 ||
		len(r.Header.Values("Content-Type")) != 1 || len(r.Header.Values("Content-Encoding")) != 0 ||
		len(r.Header.Values("Range")) != 0 || len(r.TransferEncoding) != 0 || r.ContentLength < 2 {
		fail(w, http.StatusBadRequest)
		return
	}
	if r.ContentLength > routeResultRelayLimit {
		fail(w, http.StatusRequestEntityTooLarge)
		return
	}
	select {
	case v.gate <- struct{}{}:
		defer func() { <-v.gate }()
	default:
		fail(w, http.StatusServiceUnavailable)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), routeResultRelayTimeout)
	defer cancel()
	stop := context.AfterFunc(v.ctx, cancel)
	defer stop()
	anchor, started := s.clock(), time.Now()
	current := func() time.Time {
		now := anchor.Add(time.Since(started))
		if wall := s.clock(); wall.After(now) {
			now = wall
		}
		return now
	}
	controller := http.NewResponseController(w)
	outer, _ := ctx.Deadline()
	defer controller.SetReadDeadline(time.Time{})
	defer controller.SetWriteDeadline(time.Time{})
	if controller.SetReadDeadline(outer) != nil || controller.SetWriteDeadline(outer) != nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, routeResultRelayLimit+1))
	defer clear(raw)
	if len(raw) > routeResultRelayLimit {
		fail(w, http.StatusRequestEntityTooLarge)
		return
	}
	if err != nil {
		if errors.Is(err, io.ErrUnexpectedEOF) {
			fail(w, http.StatusBadRequest)
		} else {
			fail(w, http.StatusServiceUnavailable)
		}
		return
	}
	if int64(len(raw)) != r.ContentLength {
		fail(w, http.StatusBadRequest)
		return
	}
	request, err := decodeConsoleRouteResult(raw)
	if err != nil {
		fail(w, http.StatusBadRequest)
		return
	}
	if !s.retainedRouteSessionLive(id, v) || ctx.Err() != nil {
		fail(w, http.StatusUnauthorized)
		return
	}
	if !v.principal.HasScope("syn443.control") {
		fail(w, http.StatusForbidden)
		return
	}
	if v.principal.MFAUntil(s.config.ReauthenticationACR, current()) <= current().Unix() {
		routeResultMFAChallenge(w)
		return
	}
	if !current().Add(30 * time.Second).Before(v.accessUntil) {
		if v.refresh == "" || s.token(ctx, v, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {v.refresh}, "client_id": {s.config.ClientID}}) != nil {
			fail(w, http.StatusUnauthorized)
			return
		}
	}
	if !s.retainedRouteSessionLive(id, v) || ctx.Err() != nil || !current().Before(v.expires) || !current().Before(v.accessUntil) {
		fail(w, http.StatusUnauthorized)
		return
	}
	if !v.principal.HasScope("syn443.control") {
		fail(w, http.StatusForbidden)
		return
	}
	mfaUntil := v.principal.MFAUntil(s.config.ReauthenticationACR, current())
	if mfaUntil <= current().Unix() {
		routeResultMFAChallenge(w)
		return
	}
	localUntil := v.expires
	if v.accessUntil.Before(localUntil) {
		localUntil = v.accessUntil
	}
	if mfa := time.Unix(mfaUntil, 0); mfa.Before(localUntil) {
		localUntil = mfa
	}
	localDeadline := time.Now().Add(localUntil.Sub(current()))
	call, cancelCall := context.WithDeadline(ctx, localDeadline)
	defer cancelCall()
	uri := s.config.APIOrigin + contract.ResultReadPath
	proof, err := sign(v.key, http.MethodPost, uri, v.access, "", raw, current())
	if err != nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	upstream, err := http.NewRequestWithContext(call, http.MethodPost, uri, bytes.NewReader(raw))
	if err != nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	upstream.Header.Set("Content-Type", "application/json")
	upstream.Header.Set("Accept", "application/json")
	upstream.Header.Set("Accept-Encoding", "identity")
	upstream.Header.Set("Authorization", "DPoP "+v.access)
	upstream.Header.Set("DPoP", proof)
	if call.Err() != nil || !s.retainedRouteSessionLive(id, v) {
		fail(w, http.StatusUnauthorized)
		return
	}
	dispatchStarted := time.Now()
	response, err := s.client.Do(upstream)
	if err != nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	defer response.Body.Close()
	if call.Err() != nil || !s.retainedRouteSessionLive(id, v) {
		fail(w, http.StatusUnauthorized)
		return
	}
	if response.StatusCode != http.StatusOK {
		data, e := io.ReadAll(io.LimitReader(response.Body, 129))
		defer clear(data)
		if !s.retainedRouteSessionLive(id, v) || call.Err() != nil {
			fail(w, http.StatusUnauthorized)
			return
		}
		if response.StatusCode == http.StatusForbidden && e == nil && reauthenticationChallenge(data) {
			routeResultMFAChallenge(w)
			return
		}
		status := response.StatusCode
		switch status {
		case http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound,
			http.StatusRequestEntityTooLarge, http.StatusTooManyRequests, http.StatusServiceUnavailable:
			// Only documented closed private-reader statuses cross this hop.
		default:
			status = http.StatusBadGateway
		}
		if status == http.StatusTooManyRequests {
			w.Header().Set("Retry-After", "60")
		}
		fail(w, status)
		return
	}
	hopDeadline, err := retainedRouteHopDeadline(response.Header, dispatchStarted)
	if err != nil || !time.Now().Before(hopDeadline) || response.ContentLength < 2 || response.ContentLength > routeResultRelayLimit || response.Uncompressed ||
		len(response.TransferEncoding) != 0 || len(response.Header.Values("Content-Encoding")) != 0 ||
		len(response.Header.Values("Content-Type")) != 1 || response.Header.Get("Content-Type") != "application/json" {
		fail(w, http.StatusBadGateway)
		return
	}
	read, cancelRead := context.WithDeadline(call, hopDeadline)
	defer cancelRead()
	stopRead := context.AfterFunc(read, cancelCall)
	defer stopRead()
	data, err := io.ReadAll(io.LimitReader(response.Body, routeResultRelayLimit+1))
	defer clear(data)
	if err != nil || int64(len(data)) != response.ContentLength || read.Err() != nil {
		fail(w, http.StatusBadGateway)
		return
	}
	var view contract.RetainedResultView
	canonical, e := policy.Canonical(data)
	defer clear(canonical)
	if e != nil || !bytes.Equal(canonical, data) || identity.DecodeConfiguration(data, &view) != nil || view.Validate() != nil ||
		view.TargetDevice != request.TargetDevice || view.CommandID != request.CommandID {
		fail(w, http.StatusBadGateway)
		return
	}
	if !s.retainedRouteSessionLive(id, v) || read.Err() != nil || !current().Before(v.expires) || !current().Before(v.accessUntil) {
		fail(w, http.StatusUnauthorized)
		return
	}
	mfaUntil = v.principal.MFAUntil(s.config.ReauthenticationACR, current())
	if mfaUntil <= current().Unix() {
		routeResultMFAChallenge(w)
		return
	}
	until := time.UnixMilli(view.RetainedUntilMs)
	if !current().Before(until) {
		fail(w, http.StatusForbidden)
		return
	}
	for _, value := range []time.Time{v.expires, v.accessUntil, time.Unix(mfaUntil, 0)} {
		if value.Before(until) {
			until = value
		}
	}
	deadline := time.Now().Add(until.Sub(current()))
	if hopDeadline.Before(deadline) {
		deadline = hopDeadline
	}
	if outer.Before(deadline) {
		deadline = outer
	}
	if read.Err() != nil || !time.Now().Before(deadline) || controller.SetWriteDeadline(deadline) != nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	if !s.retainedRouteSessionLive(id, v) || read.Err() != nil {
		fail(w, http.StatusUnauthorized)
		return
	}
	w.Header().Del(contract.ResultReadBudgetHeader)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	// There is no retry or second error reply after any result byte is committed.
	if n, e := w.Write(data); e != nil || n != len(data) {
		return
	}
	_ = controller.Flush()
}
