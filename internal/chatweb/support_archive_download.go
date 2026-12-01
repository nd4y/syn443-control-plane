package chatweb

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/supportarchive"
)

const archiveDownloadConsolePath = "/control/archive/download"

func (s *Server) supportArchiveDownloadEnabled() bool {
	return s.config.ControlConsole && s.config.ControlArchiveDownloadOrigin != "" && s.config.ReauthenticationACR != ""
}

func (s *Server) downloadRetainedArchive(ctx context.Context, w http.ResponseWriter, id string, v *session, raw []byte) {
	now := s.clock()
	if v.principal.MFAUntil(s.config.ReauthenticationACR, now) <= now.Unix() {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		reply(w, map[string]string{"code": "catalog_reauthentication_required"})
		return
	}
	uri := s.config.ControlArchiveDownloadOrigin + supportarchive.DownloadPath
	proof, err := sign(v.key, http.MethodPost, uri, v.access, "", raw, now)
	if err != nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	call, cancel := context.WithTimeout(ctx, 7*time.Second)
	defer cancel()
	r, err := http.NewRequestWithContext(call, http.MethodPost, uri, bytes.NewReader(raw))
	if err != nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	r.Header.Set("Accept", supportarchive.DownloadMediaType)
	r.Header.Set("Accept-Encoding", "identity")
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Authorization", "DPoP "+v.access)
	r.Header.Set("DPoP", proof)
	response, err := s.client.Do(r)
	if err != nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		switch response.StatusCode {
		case http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusTooManyRequests:
			fail(w, response.StatusCode)
		default:
			fail(w, http.StatusBadGateway)
		}
		return
	}
	if response.ContentLength < 22 || response.ContentLength > supportarchive.MaxArchiveBytes || response.Uncompressed ||
		len(response.Header.Values("Content-Encoding")) != 0 ||
		len(response.Header.Values("Content-Type")) != 1 || response.Header.Get("Content-Type") != supportarchive.DownloadMediaType ||
		len(response.Header.Values("Content-Disposition")) != 1 || response.Header.Get("Content-Disposition") != supportarchive.DownloadDisposition {
		fail(w, http.StatusBadGateway)
		return
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, response.ContentLength+1))
	defer clear(data)
	if err != nil || int64(len(data)) != response.ContentLength {
		fail(w, http.StatusBadGateway)
		return
	}
	s.mu.Lock()
	live := s.sessions[id] == v && s.liveParentLocked(id)
	s.mu.Unlock()
	now = s.clock()
	if !live || call.Err() != nil || !now.Before(v.accessUntil) || v.principal.MFAUntil(s.config.ReauthenticationACR, now) <= now.Unix() {
		fail(w, http.StatusUnauthorized)
		return
	}
	w.Header().Set("Content-Type", supportarchive.DownloadMediaType)
	w.Header().Set("Content-Disposition", supportarchive.DownloadDisposition)
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	_, _ = w.Write(data)
}
