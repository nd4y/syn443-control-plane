//go:build postgres

package enrollment

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"log"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/nd4y/syn443-control-plane/internal/supportchat"
)

// Use the real request verifier and SQL storage. Never include response text,
// headers, a DB row, or the log buffer in a test failure.
func TestChatCredentialsStayOutOfSQLResponsesAndStandardLogs(t *testing.T) {
	f, owner := chatSetup(t)
	other := chatOther(t, f, "synthetic-other")
	conversation := chatSelf(t, f, owner)
	data := []byte("synthetic-file-" + random())
	message := "synthetic-message-" + random()
	name := "file-" + chatID("e") + ".bin"
	var captured bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&captured)
	defer log.SetOutput(previous)

	var sensitive []string
	reject := func(where string, content []byte, markers []string) {
		t.Helper()
		for _, marker := range markers {
			if marker == "" || bytes.Contains(content, []byte(marker)) ||
				bytes.Contains(content, []byte(hex.EncodeToString([]byte(marker)))) ||
				bytes.Contains(content, []byte(base64.StdEncoding.EncodeToString([]byte(marker)))) {
				t.Fatalf("unexpected sensitive value in %s", where)
			}
		}
	}
	call := func(c chatClient, action string, body any, want int) []byte {
		t.Helper()
		payload, err := json.Marshal(body)
		if err != nil {
			t.Fatal("fixture encoding")
		}
		endpoint := f.origin + "/v1/chat/" + action
		proof := signed(t, c.key, http.MethodPost, endpoint, c.session.AccessToken, c.session.Nonce, payload, f.now)
		cookie := random()
		sensitive = append(sensitive, c.session.AccessToken, c.session.RefreshToken, proof, cookie)
		req := httptest.NewRequest(http.MethodPost, endpoint, bytes.NewReader(payload))
		req.RemoteAddr = "127.0.0.1:12345"
		req.Header.Set("Authorization", "DPoP "+c.session.AccessToken)
		req.Header.Set("DPoP", proof)
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(&http.Cookie{Name: "synthetic", Value: cookie})
		response := httptest.NewRecorder()
		f.api.ServeHTTP(response, req)
		if response.Code != want {
			t.Fatalf("unexpected %s status %d", action, response.Code)
		}
		headers, err := json.Marshal(response.Header())
		if err != nil {
			t.Fatal("header encoding")
		}
		reject("response headers", headers, sensitive)
		reject("response body", response.Body.Bytes(), sensitive)
		if want != http.StatusOK {
			reject("denial", response.Body.Bytes(), []string{message, name, string(data)})
		}
		return response.Body.Bytes()
	}
	raw := call(owner, "uploads/begin", supportchat.UploadRequest{
		Conversation: conversation, ClientID: chatID("c"), Name: name, MIME: "application/octet-stream",
		Size: int64(len(data)), SHA256: supportchat.Hash(data), Kind: "file",
	}, http.StatusOK)
	var begun struct {
		Attachment supportchat.Attachment `json:"attachment"`
	}
	if json.Unmarshal(raw, &begun) != nil || begun.Attachment.ID == "" {
		t.Fatal("missing attachment")
	}
	upload := begun.Attachment.ID
	part := map[string]any{"upload": upload, "part": 0, "data": data, "sha256": supportchat.Hash(data)}
	call(other, "uploads/part", part, http.StatusForbidden)
	call(owner, "uploads/part", part, http.StatusOK)
	call(owner, "uploads/complete", map[string]string{"upload": upload}, http.StatusOK)
	call(owner, "send", supportchat.SendRequest{Conversation: conversation, ClientID: chatID("d"), Text: message, Attachments: []string{upload}}, http.StatusOK)
	query := map[string]any{"attachment": upload, "part": 0}
	call(other, "download", query, http.StatusForbidden)
	var download struct {
		Data []byte `json:"data"`
	}
	if json.Unmarshal(call(owner, "download", query, http.StatusOK), &download) != nil || !bytes.Equal(download.Data, data) {
		t.Fatal("authorized download lost its bytes")
	}

	// Read only synthetic application rows, with no credential in the query or arguments.
	var document []byte
	err := fixtureOwner.QueryRow(`SELECT jsonb_build_object(
 'threads',(SELECT jsonb_agg(t) FROM chat_conversations t),
 'messages',(SELECT jsonb_agg(m) FROM chat_messages m),
 'uploads',(SELECT jsonb_agg(u) FROM chat_uploads u),
 'chunks',(SELECT jsonb_agg(c) FROM chat_chunks c),
 'cursors',(SELECT jsonb_agg(r) FROM chat_read_cursors r),
 'operators',(SELECT jsonb_agg(a) FROM chat_admins a),
 'limits',(SELECT jsonb_agg(l) FROM chat_upload_limits l),
 'audit',(SELECT jsonb_agg(h) FROM chat_upload_limits_audit h))`).Scan(&document)
	if err != nil || !bytes.Contains(document, []byte(message)) || !bytes.Contains(document, []byte(name)) ||
		!bytes.Contains(document, []byte(hex.EncodeToString(data))) {
		t.Fatal("incomplete SQL evidence")
	}
	reject("chat tables", document, sensitive)
	reject("standard application log", captured.Bytes(), append(sensitive, message, name, string(data)))
}
