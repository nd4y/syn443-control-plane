//go:build postgres && chatrestart

package enrollment

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/supportchat"
)

// The launcher owns the only container that may be stopped. This separate
// build tag keeps the shared PostgreSQL test suite out of the restart path.
func restartChatPostgres(t *testing.T) {
	t.Helper()
	dir := os.Getenv("SYN443_CHAT_RESTART_DIR")
	if !filepath.IsAbs(dir) {
		t.Fatal("isolated chat restart launcher required")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 70*time.Second)
	defer cancel()
	// The owner pool was opened by TestMain. Never reuse a pre-stop socket.
	fixtureOwner.SetMaxIdleConns(0)
	identify := func() (string, time.Time) {
		t.Helper()
		var cluster, database string
		var started time.Time
		err := fixtureOwner.QueryRowContext(ctx,
			`SELECT (pg_control_system()).system_identifier::text, current_database(), pg_postmaster_start_time()`).
			Scan(&cluster, &database, &started)
		if err != nil || cluster == "" || !strings.HasPrefix(database, "syn443_chat_") || started.IsZero() {
			t.Fatal("cannot identify the disposable PostgreSQL fixture")
		}
		return cluster + "/" + database, started
	}
	cluster, started := identify()
	request, err := os.OpenFile(filepath.Join(dir, "request"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil || request.Close() != nil {
		t.Fatal("cannot request the database restart")
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "ready")); err == nil {
			break
		} else if !os.IsNotExist(err) {
			t.Fatal("cannot check database readiness")
		}
		select {
		case <-ctx.Done():
			t.Fatal("database restart timed out")
		case <-time.After(100 * time.Millisecond):
		}
	}
	same, restarted := identify()
	if same != cluster || !restarted.After(started) {
		t.Fatal("expected a new PostgreSQL process on the original cluster and database")
	}
}

// Use the existing synthetic enrollment helper to issue two real device
// sessions. Every chat operation below goes over HTTP to enrollment-api.
func TestChatReplayAfterPostgresAndAPIProcessRestart(t *testing.T) {
	if !filepath.IsAbs(os.Getenv("SYN443_CHAT_RESTART_DIR")) {
		t.Fatal("run with tools/test_chat_restart.sh")
	}
	f := newFixture(t, 2)
	// The executable loads discovery and the signing key on each startup.
	signer, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal("cannot create the local discovery fixture")
	}
	var issuer string
	idp := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/realms/test/.well-known/openid-configuration":
			json.NewEncoder(w).Encode(map[string]string{"issuer": issuer, "jwks_uri": issuer + "/protocol/openid-connect/certs"})
		case "/realms/test/protocol/openid-connect/certs":
			json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{"kty": "RSA", "use": "sig", "alg": "RS256", "kid": "fixture", "n": b64.EncodeToString(signer.N.Bytes()), "e": "AQAB"}}})
		default:
			http.NotFound(w, r)
		}
	}))
	issuer = "http://" + idp.Listener.Addr().String() + "/realms/test"
	idp.Start()
	defer idp.Close()
	f.now = time.Now().UTC().Truncate(time.Second)
	f.api.Clock = func() time.Time { return f.now }
	f.grant.Issuer, f.grant.Until = issuer, f.now.Unix()+7200
	if Authorize(t.Context(), fixtureOwner, f.grant, f.now) != nil {
		t.Fatal("unable to prepare the chat owner")
	}
	device := func() chatClient {
		k := key(t)
		session, _, _ := f.register(t, k)
		return chatClient{k, session, Owner(f.grant.Issuer, f.grant.Subject)}
	}
	a, b := device(), device()
	if a.session.DeviceID == b.session.DeviceID {
		t.Fatal("expected separate device sessions")
	}

	socket, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal("loopback address unavailable")
	}
	address := socket.Addr().String()
	socket.Close()
	origin := "http://" + address
	public, err := x509.MarshalPKIXPublicKey(&f.key.PublicKey)
	if err != nil {
		t.Fatal("invalid fixture root")
	}
	config := filepath.Join(t.TempDir(), "api.json")
	privateJSON(t, config, Config{
		Listen: address, Origin: origin, Issuer: issuer, Audience: "syn443-api", ClientID: "syn443-android",
		Database: fixtureAPIDSN, EncryptionKey: base64.StdEncoding.EncodeToString(f.encryption),
		Roots:       map[string]string{"fixture-root": base64.StdEncoding.EncodeToString(public)},
		FixtureHTTP: true, ChatEnabled: true,
	})
	client := &http.Client{
		Transport:     &http.Transport{DisableKeepAlives: true},
		Timeout:       4 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	startAPI := func() func() {
		t.Helper()
		stop, _ := startProcess(t, "enrollment-api", []string{"SYN443_ENROLLMENT_CONFIG=" + config})
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			res, err := client.Get(origin + "/readyz")
			if err == nil {
				res.Body.Close()
				if res.StatusCode == http.StatusOK {
					return stop
				}
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatal("chat API readiness failed")
		return nil
	}

	post := func(c chatClient, action string, body any, status int, out any) {
		t.Helper()
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal("invalid synthetic chat request")
		}
		uri := origin + "/v1/chat/" + action
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, uri, bytes.NewReader(raw))
		if err != nil {
			t.Fatal("invalid loopback request")
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "DPoP "+c.session.AccessToken)
		req.Header.Set("DPoP", signed(t, c.key, http.MethodPost, uri, c.session.AccessToken, c.session.Nonce, raw, time.Now()))
		res, err := client.Do(req)
		if err != nil {
			t.Fatal("chat API transport failed")
		}
		defer res.Body.Close()
		if res.StatusCode != status {
			t.Fatalf("unexpected %s status %d", action, res.StatusCode)
		}
		// Deliberately discard the first receipt without reading its body.
		if out == nil {
			return
		}
		reply, err := io.ReadAll(io.LimitReader(res.Body, 524289))
		if err != nil || len(reply) > 524288 {
			t.Fatal("invalid chat API response size")
		}
		if action == "download" {
			err = identity.DecodeAttachmentChunk(reply, out)
		} else {
			err = identity.Decode(reply, out, true)
		}
		if err != nil {
			t.Fatal("invalid chat API response")
		}
	}
	stop := startAPI()
	var self struct {
		Conversation supportchat.Conversation `json:"conversation"`
		Admin        bool                     `json:"admin"`
	}
	post(a, "self", struct{}{}, http.StatusOK, &self)
	thread := self.Conversation.ID
	if !supportchat.ID.MatchString(thread) || self.Conversation.Owner != a.owner || self.Admin {
		t.Fatal("unexpected owner of the synthetic conversation")
	}
	message := func(id, text string) supportchat.SendRequest {
		return supportchat.SendRequest{Conversation: thread, ClientID: chatID(id), Text: text, Attachments: []string{}}
	}
	history := func(c chatClient) []supportchat.Message {
		t.Helper()
		var page struct {
			Messages []supportchat.Message `json:"messages"`
			PeerRead int64                 `json:"peerRead"`
		}
		post(c, "messages", map[string]string{"conversation": thread}, http.StatusOK, &page)
		return page.Messages
	}
	// A full chunk and a distinct short tail must both survive with the
	// message whose first send receipt the client deliberately discards.
	parts := [][]byte{bytes.Repeat([]byte{0xa5}, supportchat.ChunkBytes), []byte("synthetic restart tail")}
	data := bytes.Join(parts, nil)
	upload := supportchat.UploadRequest{Conversation: thread, ClientID: chatID("d"), Name: "restart.bin",
		Kind: "file", MIME: "application/octet-stream", Size: int64(len(data)), SHA256: supportchat.Hash(data)}
	type uploadStatus struct {
		Attachment supportchat.Attachment `json:"attachment"`
		Complete   bool                   `json:"complete"`
		Parts      []int                  `json:"parts"`
	}
	var staged, completed uploadStatus
	post(a, "uploads/begin", upload, http.StatusOK, &staged)
	file := supportchat.Attachment{ID: staged.Attachment.ID, Name: upload.Name, Kind: upload.Kind,
		MIME: upload.MIME, Size: upload.Size, SHA256: upload.SHA256}
	if !supportchat.ID.MatchString(file.ID) || staged.Attachment != file || staged.Complete || len(staged.Parts) != 0 {
		t.Fatal("unexpected initial upload state")
	}
	for i, part := range parts {
		var ack struct {
			OK bool `json:"ok"`
		}
		post(a, "uploads/part", map[string]any{"upload": file.ID, "part": i, "data": part, "sha256": supportchat.Hash(part)}, http.StatusOK, &ack)
		if !ack.OK {
			t.Fatal("missing upload acknowledgement", i)
		}
	}
	post(a, "uploads/complete", map[string]string{"upload": file.ID}, http.StatusOK, &completed)
	if !completed.Complete || completed.Attachment != file || !reflect.DeepEqual(completed.Parts, []int{0, 1}) || len(history(b)) != 0 {
		t.Fatal("expected a verified upload and no visible message before send")
	}
	first, second := message("a", "first"), message("b", "second")
	first.Attachments = []string{file.ID}
	post(a, "send", first, http.StatusOK, nil)
	var sent supportchat.Message
	post(b, "send", second, http.StatusOK, &sent)
	before := history(a)
	if len(before) != 2 || !reflect.DeepEqual(before[0], sent) || before[0].ID == before[1].ID {
		t.Fatal("expected two distinct committed messages")
	}
	if !reflect.DeepEqual(before[1].Attachments, []supportchat.Attachment{file}) || len(before[0].Attachments) != 0 {
		t.Fatal("the upload must be linked only to the first message")
	}
	for index, request := range []supportchat.SendRequest{second, first} {
		row := before[index]
		if row.Sequence != int64(2-index) || !supportchat.ID.MatchString(row.ID) || row.Sender != a.owner ||
			row.Conversation != thread || row.ClientID != request.ClientID || row.Text != request.Text {
			t.Fatal("initial publication or sequence is inconsistent")
		}
	}

	stop()
	if conn, err := net.DialTimeout("tcp4", address, time.Second); err == nil {
		conn.Close()
		t.Fatal("previous chat API still accepts connections")
	}
	restartChatPostgres(t)
	stop = startAPI()
	defer stop()
	if !reflect.DeepEqual(before, history(a)) {
		t.Fatal("committed messages changed across the service restart")
	}
	checkDownload := func(c chatClient) {
		t.Helper()
		var restored []byte
		for i, expected := range parts {
			var chunk struct {
				Data   []byte `json:"data"`
				SHA256 string `json:"sha256"`
			}
			post(c, "download", map[string]any{"attachment": file.ID, "part": i}, http.StatusOK, &chunk)
			if !bytes.Equal(chunk.Data, expected) || chunk.SHA256 != supportchat.Hash(expected) {
				t.Fatal("attachment content or chunk digest changed after restart", i)
			}
			restored = append(restored, chunk.Data...)
		}
		if int64(len(restored)) != file.Size || supportchat.Hash(restored) != file.SHA256 {
			t.Fatal("download does not match the published attachment")
		}
	}
	// Verify persistence before any retry could recreate a missing link.
	checkDownload(b)
	// Retry each original body under the other device's session and a new proof.
	for _, retry := range []struct {
		device   chatClient
		request  supportchat.SendRequest
		expected supportchat.Message
	}{{b, first, before[1]}, {a, second, before[0]}} {
		var replay supportchat.Message
		post(retry.device, "send", retry.request, http.StatusOK, &replay)
		if !reflect.DeepEqual(replay, retry.expected) {
			t.Fatal("replayed client ID changed the committed receipt")
		}
	}
	changed := first
	changed.Text = "changed"
	for _, altered := range []supportchat.SendRequest{changed, message("a", "first")} {
		var conflict struct {
			Code string `json:"code"`
		}
		post(b, "send", altered, http.StatusConflict, &conflict)
		if conflict.Code != "idempotency_conflict" || !reflect.DeepEqual(before, history(b)) {
			t.Fatal("conflicting text or attachment altered the conversation")
		}
	}
	checkDownload(a)
	third := message("c", "third")
	var next supportchat.Message
	post(a, "send", third, http.StatusOK, &next)
	after := history(b)
	if next.Sequence != 3 || next.ClientID != third.ClientID || next.Text != third.Text ||
		next.Sender != a.owner || next.Conversation != thread || len(after) != 3 ||
		!reflect.DeepEqual(after[0], next) || !reflect.DeepEqual(after[1:], before) {
		t.Fatal("restart, replay or conflict changed the server order")
	}
}
