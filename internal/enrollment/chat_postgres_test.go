//go:build postgres

package enrollment

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/supportchat"
)

type chatClient struct {
	key     *ecdsa.PrivateKey
	session Session
	owner   string
}

func chatSetup(t *testing.T) (*fixture, chatClient) {
	f := newFixture(t, 4)
	f.api.ChatEnabled = true
	k := key(t)
	s, _, _ := f.register(t, k)
	return f, chatClient{k, s, Owner(f.grant.Issuer, f.grant.Subject)}
}
func chatOther(t *testing.T, f *fixture, subject string) chatClient {
	old := f.grant
	f.grant.Subject = subject
	if e := Authorize(context.Background(), fixtureOwner, f.grant, f.now); e != nil {
		t.Fatal(e)
	}
	k := key(t)
	s, _, _ := f.register(t, k)
	c := chatClient{k, s, Owner(f.grant.Issuer, subject)}
	f.grant = old
	return c
}
func chatCall(t *testing.T, f *fixture, c chatClient, action string, value any, status int) *httptest.ResponseRecorder {
	t.Helper()
	raw, e := json.Marshal(value)
	if e != nil {
		t.Fatal(e)
	}
	r := f.call(t, c.key, "POST", "/v1/chat/"+action, c.session.AccessToken, c.session.Nonce, raw)
	if r.Code != status {
		// A response may contain a message or an attachment chunk.
		t.Fatalf("chat status %d, expected %d", r.Code, status)
	}
	return r
}
func chatSelf(t *testing.T, f *fixture, c chatClient) string {
	r := chatCall(t, f, c, "self", struct{}{}, 200)
	var out struct {
		Conversation supportchat.Conversation `json:"conversation"`
		Admin        bool                     `json:"admin"`
	}
	if identity.Decode(r.Body.Bytes(), &out, true) != nil {
		t.Fatal("self shape")
	}
	return out.Conversation.ID
}
func chatID(n string) string { return strings.Repeat(n, 32) }
func chatAdmin(t *testing.T, c chatClient, on bool) {
	if _, e := fixtureOwner.Exec(`INSERT INTO chat_admins(owner,enabled) VALUES($1,$2) ON CONFLICT(owner) DO UPDATE SET enabled=excluded.enabled`, c.owner, on); e != nil {
		t.Fatal(e)
	}
}
func TestChatMessageIdempotencyPersistenceAndRead(t *testing.T) {
	f, c := chatSetup(t)
	id := chatSelf(t, f, c)
	secondKey := key(t)
	s, _, _ := f.register(t, secondKey)
	second := chatClient{secondKey, s, c.owner}
	if chatSelf(t, f, second) != id {
		t.Fatal("duplicate per-device conversation")
	}
	request := supportchat.SendRequest{Conversation: id, ClientID: chatID("a"), Text: "<script>synthetic</script>"}
	a := chatCall(t, f, c, "send", request, 200)
	b := chatCall(t, f, second, "send", request, 200)
	if a.Body.String() != b.Body.String() {
		t.Fatal("lost-response retry changed message")
	}
	request.Text = "different"
	chatCall(t, f, c, "send", request, 409)
	chatCall(t, f, c, "messages", map[string]any{"conversation": id}, 200)
	chatCall(t, f, c, "messages", map[string]any{"conversation": id, "after": 1}, 200)
	chatCall(t, f, c, "messages", map[string]any{"conversation": id, "before": 2}, 200)
	chatCall(t, f, c, "messages", map[string]any{"conversation": id, "before": 2, "after": 1}, 400)
	chatCall(t, f, c, "read", map[string]any{"conversation": id, "sequence": 1}, 200)
	chatCall(t, f, c, "read", map[string]any{"conversation": id, "sequence": 0}, 200)
	chatCall(t, f, c, "read", map[string]any{"conversation": id, "sequence": 2}, 400)
	var seq, count int
	if e := fixtureOwner.QueryRow(`SELECT last_seq FROM chat_read_cursors WHERE conversation=$1 AND reader=$2`, id, c.owner).Scan(&seq); e != nil || seq != 1 {
		t.Fatal("read cursor regression")
	}
	if e := fixtureOwner.QueryRow(`SELECT count(*) FROM chat_messages WHERE conversation=$1`, id).Scan(&count); e != nil || count != 1 {
		t.Fatal("message duplicated")
	}
	recreated, _ := NewStore(fixtureAPI, f.encryption)
	f.api.Store = recreated
	if got := chatCall(t, f, second, "send", supportchat.SendRequest{Conversation: id, ClientID: chatID("a"), Text: "<script>synthetic</script>"}, 200); got.Body.String() != a.Body.String() {
		t.Fatal("persistent receipt")
	}
	chatCall(t, f, c, "self", map[string]string{"owner": "other"}, 400)
	chatCall(t, f, c, "send", map[string]string{"conversation": id, "clientId": chatID("b"), "text": ""}, 400)
}
func requireChatPeerRead(t *testing.T, f *fixture, viewer chatClient, conversation string, want int64) {
	t.Helper()
	r := chatCall(t, f, viewer, "messages", map[string]string{"conversation": conversation}, http.StatusOK)
	var page struct {
		Messages []supportchat.Message `json:"messages"`
		PeerRead *int64                `json:"peerRead"`
	}
	if identity.Decode(r.Body.Bytes(), &page, true) != nil || page.PeerRead == nil {
		t.Fatal("missing or invalid chat read receipt")
	}
	if *page.PeerRead != want {
		t.Fatalf("peer read through %d, want %d", *page.PeerRead, want)
	}
}

func TestChatPeerReadSeparatesOwnerDevicesOperatorsAndForeignUsers(t *testing.T) {
	f, user := chatSetup(t)
	conversation := chatSelf(t, f, user)
	secondKey := key(t)
	secondSession, _, _ := f.register(t, secondKey)
	second := chatClient{secondKey, secondSession, user.owner}
	operator := chatOther(t, f, "synthetic-operator")
	colleague := chatOther(t, f, "synthetic-colleague")
	foreign := chatOther(t, f, "synthetic-foreign")
	chatAdmin(t, operator, true)
	chatAdmin(t, colleague, true)
	send := func(sender chatClient, clientID string) {
		t.Helper()
		chatCall(t, f, sender, "send", supportchat.SendRequest{
			Conversation: conversation, ClientID: chatID(clientID), Text: "synthetic",
		}, http.StatusOK)
	}
	read := func(reader chatClient, sequence int) {
		t.Helper()
		chatCall(t, f, reader, "read", map[string]any{"conversation": conversation, "sequence": sequence}, http.StatusOK)
	}

	send(user, "a")
	requireChatPeerRead(t, f, operator, conversation, 0)
	requireChatPeerRead(t, f, user, conversation, 0)
	chatCall(t, f, foreign, "messages", map[string]string{"conversation": conversation}, http.StatusForbidden)
	chatCall(t, f, foreign, "read", map[string]any{"conversation": conversation, "sequence": 1}, http.StatusForbidden)
	read(second, 1)
	requireChatPeerRead(t, f, user, conversation, 0)
	requireChatPeerRead(t, f, operator, conversation, 1)

	read(operator, 1)
	requireChatPeerRead(t, f, second, conversation, 1)
	send(operator, "b")
	requireChatPeerRead(t, f, user, conversation, 1)
	read(colleague, 2)
	requireChatPeerRead(t, f, user, conversation, 2)
	// A colleague reading the reply cannot acknowledge it on the user's behalf.
	requireChatPeerRead(t, f, operator, conversation, 1)
	requireChatPeerRead(t, f, colleague, conversation, 1)
	read(user, 2)
	requireChatPeerRead(t, f, operator, conversation, 2)
	send(second, "c")
	requireChatPeerRead(t, f, second, conversation, 2)
	read(operator, 3)
	read(colleague, 1)
	requireChatPeerRead(t, f, user, conversation, 3)
	requireChatPeerRead(t, f, colleague, conversation, 2)
}

func TestChatPeerReadInOwnConversationSurvivesAdminRoleChanges(t *testing.T) {
	f, user := chatSetup(t)
	operator := chatOther(t, f, "synthetic-operator")
	chatAdmin(t, operator, true)
	chatAdmin(t, user, true)
	id := chatSelf(t, f, user)
	chatCall(t, f, user, "send", supportchat.SendRequest{Conversation: id, ClientID: chatID("a"), Text: "first"}, 200)
	chatCall(t, f, user, "read", map[string]any{"conversation": id, "sequence": 1}, 200)
	requireChatPeerRead(t, f, user, id, 0)
	requireChatPeerRead(t, f, operator, id, 1)

	chatAdmin(t, user, false)
	requireChatPeerRead(t, f, user, id, 0)
	chatCall(t, f, operator, "read", map[string]any{"conversation": id, "sequence": 1}, 200)
	chatCall(t, f, user, "send", supportchat.SendRequest{Conversation: id, ClientID: chatID("b"), Text: "second"}, 200)
	chatCall(t, f, user, "read", map[string]any{"conversation": id, "sequence": 2}, 200)
	requireChatPeerRead(t, f, user, id, 1)

	chatAdmin(t, user, true)
	chatAdmin(t, operator, false)
	chatCall(t, f, operator, "messages", map[string]string{"conversation": id}, http.StatusForbidden)
	chatCall(t, f, operator, "read", map[string]any{"conversation": id, "sequence": 2}, http.StatusForbidden)
	requireChatPeerRead(t, f, user, id, 1)
	chatAdmin(t, operator, true)
	requireChatPeerRead(t, f, operator, id, 2)
	chatCall(t, f, operator, "read", map[string]any{"conversation": id, "sequence": 2}, 200)
	requireChatPeerRead(t, f, user, id, 2)
}

func TestChatOwnershipAndLiveAdminRevocation(t *testing.T) {
	f, user := chatSetup(t)
	id := chatSelf(t, f, user)
	other := chatOther(t, f, "synthetic-other")
	admin := chatOther(t, f, "synthetic-admin")
	chatAdmin(t, admin, true)
	for _, c := range []chatClient{user, other} {
		chatCall(t, f, c, "inbox", struct{}{}, 403)
	}
	chatCall(t, f, other, "messages", map[string]any{"conversation": id}, 403)
	chatCall(t, f, other, "send", supportchat.SendRequest{Conversation: id, ClientID: chatID("a"), Text: "forbidden"}, 403)
	chatCall(t, f, other, "read", map[string]any{"conversation": id, "sequence": 0}, 403)
	chatCall(t, f, admin, "inbox", struct{}{}, 200)
	chatCall(t, f, admin, "inbox", map[string]any{"before": f.now.Unix(), "beforeId": chatID("f")}, 200)
	chatCall(t, f, admin, "inbox", map[string]any{"before": 1}, 400)
	chatCall(t, f, admin, "send", supportchat.SendRequest{Conversation: id, ClientID: chatID("b"), Text: "reply"}, 200)
	data := []byte("synthetic")
	upload := chatBegin(t, f, admin, id, chatID("a"), data, "application/octet-stream", "file")
	chatAdmin(t, admin, false)
	chatCall(t, f, admin, "messages", map[string]any{"conversation": id}, 403)
	chatCall(t, f, admin, "uploads/status", map[string]any{"upload": upload}, 403)
	chatCall(t, f, admin, "uploads/part", map[string]any{"upload": upload, "part": 0, "data": data, "sha256": supportchat.Hash(data)}, 403)
	chatCall(t, f, admin, "uploads/complete", map[string]any{"upload": upload}, 403)
	if _, e := fixtureOwner.Exec(`UPDATE identity_devices SET active=false WHERE id=$1`, user.session.DeviceID); e != nil {
		t.Fatal(e)
	}
	chatCall(t, f, user, "messages", map[string]any{"conversation": id}, 403)
	if _, e := fixtureAPI.Exec(`UPDATE chat_admins SET enabled=true WHERE owner=$1`, admin.owner); e == nil {
		t.Fatal("API escalated chat authority")
	}
	if _, e := fixturePublisher.Exec(`SELECT * FROM chat_messages`); e == nil {
		t.Fatal("publisher read chat contents")
	}
}

func TestChatCompletedUploadRechecksRevokedAdminBeforeSend(t *testing.T) {
	f, owner := chatSetup(t)
	conversation := chatSelf(t, f, owner)
	admin := chatOther(t, f, "synthetic-admin")
	other := chatOther(t, f, "synthetic-other")
	chatAdmin(t, admin, true)

	data := []byte("synthetic staged attachment")
	upload := chatBegin(t, f, admin, conversation, chatID("a"), data, "application/octet-stream", "file")
	chatCall(t, f, admin, "uploads/part", map[string]any{
		"upload": upload, "part": 0, "data": data, "sha256": supportchat.Hash(data),
	}, http.StatusOK)
	chatCall(t, f, admin, "uploads/complete", map[string]string{"upload": upload}, http.StatusOK)

	checkStaged := func() {
		t.Helper()
		var staged bool
		err := fixtureOwner.QueryRow(`SELECT EXISTS (
			SELECT 1 FROM chat_uploads u
			JOIN chat_conversations c ON c.id=u.conversation
			JOIN chat_chunks p ON p.upload=u.id AND p.part=0
			WHERE u.id=$1 AND c.id=$2 AND u.sender=$3 AND p.data=$4
			AND u.complete AND u.message_id IS NULL AND c.next_seq=1
			AND NOT EXISTS (SELECT 1 FROM chat_messages WHERE conversation=c.id)
		)`, upload, conversation, admin.owner, data).Scan(&staged)
		if err != nil {
			t.Fatal(err)
		}
		if !staged {
			t.Fatal("expected a completed, unlinked upload and an empty conversation")
		}
	}
	denied := func(client chatClient, action string, body any) {
		t.Helper()
		r := chatCall(t, f, client, action, body, http.StatusForbidden)
		var failure struct {
			Code string `json:"code"`
		}
		if identity.Decode(r.Body.Bytes(), &failure, true) != nil || failure.Code != "access_denied" ||
			len(r.Header().Values("Content-Disposition")) != 0 {
			t.Fatalf("%s did not return the fixed access denial", action)
		}
	}

	checkStaged()
	request := supportchat.SendRequest{Conversation: conversation, ClientID: chatID("b"), Attachments: []string{upload}}
	chatAdmin(t, admin, false)
	denied(admin, "send", request)
	checkStaged()
	// The same session still works for the sender's own conversation.
	chatSelf(t, f, admin)
	for _, client := range []chatClient{owner, other, admin} {
		denied(client, "uploads/status", map[string]string{"upload": upload})
		denied(client, "download", map[string]any{"attachment": upload, "part": 0})
	}
}

func chatBegin(t *testing.T, f *fixture, c chatClient, conv, client string, data []byte, mime, kind string) string {
	req := supportchat.UploadRequest{Conversation: conv, ClientID: client, Name: "synthetic.bin", MIME: mime, Size: int64(len(data)), SHA256: supportchat.Hash(data), Kind: kind}
	r := chatCall(t, f, c, "uploads/begin", req, 200)
	var out struct {
		Attachment supportchat.Attachment `json:"attachment"`
		Complete   bool                   `json:"complete"`
		Parts      []int                  `json:"parts"`
	}
	if identity.Decode(r.Body.Bytes(), &out, true) != nil {
		t.Fatal("upload status shape")
	}
	return out.Attachment.ID
}
func TestChatTwentyFiveMiBResumeCommitAndPrivateDownload(t *testing.T) {
	f, c := chatSetup(t)
	id := chatSelf(t, f, c)
	other := chatOther(t, f, "synthetic-other")
	data := bytes.Repeat([]byte{42}, supportchat.MaxFileBytes)
	upload := chatBegin(t, f, c, id, chatID("a"), data, "application/octet-stream", "file")
	for n := 0; n < 100; n++ {
		chunk := data[n*supportchat.ChunkBytes : (n+1)*supportchat.ChunkBytes]
		chatCall(t, f, c, "uploads/part", map[string]any{"upload": upload, "part": n, "data": chunk, "sha256": supportchat.Hash(chunk)}, 200)
		if n == 1 {
			chatCall(t, f, c, "uploads/complete", map[string]any{"upload": upload}, 409)
			chatCall(t, f, c, "download", map[string]any{"attachment": upload, "part": 0}, 403)
		}
	}
	chatCall(t, f, c, "uploads/status", map[string]any{"upload": upload}, 200)
	chunk := data[:supportchat.ChunkBytes]
	chatCall(t, f, c, "uploads/part", map[string]any{"upload": upload, "part": 0, "data": chunk, "sha256": supportchat.Hash(chunk)}, 200)
	changed := bytes.Repeat([]byte{43}, supportchat.ChunkBytes)
	chatCall(t, f, c, "uploads/part", map[string]any{"upload": upload, "part": 0, "data": changed, "sha256": supportchat.Hash(changed)}, 409)
	chatCall(t, f, c, "uploads/complete", map[string]any{"upload": upload}, 200)
	chatCall(t, f, c, "uploads/complete", map[string]any{"upload": upload}, 200)
	chatCall(t, f, c, "send", supportchat.SendRequest{Conversation: id, ClientID: chatID("b"), Attachments: []string{upload}}, 200)
	chatCall(t, f, c, "send", supportchat.SendRequest{Conversation: id, ClientID: chatID("c"), Attachments: []string{upload}}, 409)
	r := chatCall(t, f, c, "download", map[string]any{"attachment": upload, "part": 99}, 200)
	requireChatDownload(t, r, chunk)
	chatCall(t, f, other, "download", map[string]any{"attachment": upload, "part": 0}, 403)
	chatCall(t, f, c, "uploads/cancel", map[string]any{"upload": upload}, 409)
}

func requireChatDownload(t *testing.T, r *httptest.ResponseRecorder, want []byte) {
	t.Helper()
	response := r.Result()
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("chat download status %d", response.StatusCode)
	}
	for header, expected := range map[string]string{
		"Content-Type":           "application/json",
		"Content-Disposition":    `attachment; filename="chunk.json"`,
		"X-Content-Type-Options": "nosniff",
		"Cache-Control":          "no-store",
	} {
		if values := response.Header.Values(header); len(values) != 1 || values[0] != expected {
			t.Fatalf("unsafe chat download header %s", header)
		}
	}
	var out struct {
		Data   []byte `json:"data"`
		SHA256 string `json:"sha256"`
	}
	if identity.DecodeAttachmentChunk(r.Body.Bytes(), &out) != nil || !bytes.Equal(out.Data, want) || out.SHA256 != supportchat.Hash(want) {
		t.Fatal("chat download integrity")
	}
}

func TestChatLinkedAttachmentRechecksDownloadAuthorityForEveryPart(t *testing.T) {
	f, owner := chatSetup(t)
	conversation := chatSelf(t, f, owner)
	secondKey := key(t)
	secondSession, _, _ := f.register(t, secondKey)
	second := chatClient{secondKey, secondSession, owner.owner}
	other := chatOther(t, f, "synthetic-other")
	admin := chatOther(t, f, "synthetic-admin")
	chatAdmin(t, admin, true)

	// The file is opaque, even if the payload looks like active content.
	first := bytes.Repeat([]byte(" "), supportchat.ChunkBytes)
	copy(first, "<html><svg onload='synthetic()'></svg>")
	last := []byte("</html>")
	upload := chatBegin(t, f, owner, conversation, chatID("a"), append(first, last...), "application/octet-stream", "file")
	for part, data := range [][]byte{first, last} {
		chatCall(t, f, owner, "uploads/part", map[string]any{"upload": upload, "part": part, "data": data, "sha256": supportchat.Hash(data)}, 200)
	}
	chatCall(t, f, owner, "uploads/complete", map[string]any{"upload": upload}, 200)
	partRequest := func(part int) []byte {
		body, err := json.Marshal(map[string]any{"attachment": upload, "part": part})
		if err != nil {
			t.Fatal(err)
		}
		return body
	}
	device := func(client chatClient, part int) *httptest.ResponseRecorder {
		return f.call(t, client.key, "POST", "/v1/chat/download", client.session.AccessToken, client.session.Nonce, partRequest(part))
	}
	denied := func(r *httptest.ResponseRecorder) {
		t.Helper()
		var failure struct {
			Code string `json:"code"`
		}
		if r.Code != http.StatusForbidden || len(r.Header().Values("Content-Disposition")) != 0 ||
			identity.Decode(r.Body.Bytes(), &failure, true) != nil || failure.Code != "access_denied" {
			t.Fatal("download denial exposed data or differed from the fixed refusal")
		}
	}
	// Completion alone must not make staged bytes available by attachment ID.
	denied(device(owner, 0))
	denied(device(admin, 0))
	denied(device(other, 0))
	chatCall(t, f, owner, "send", supportchat.SendRequest{Conversation: conversation, ClientID: chatID("b"), Attachments: []string{upload}}, 200)

	token := random()
	thumb, err := identity.PublicJWK(&admin.key.PublicKey).Thumbprint()
	if err != nil {
		t.Fatal(err)
	}
	f.api.ChatVerifier = &verifier{principals: map[string]identity.Principal{
		token: {Issuer: f.grant.Issuer, Subject: "synthetic-admin", Thumbprint: thumb},
	}}
	const webPath = "/v1/admin/chat/download"
	challenge := f.call(t, admin.key, "POST", webPath, token, "", partRequest(0))
	nonce := challenge.Header().Get("DPoP-Nonce")
	if challenge.Code != http.StatusUnauthorized || nonce == "" {
		t.Fatal("missing chat download challenge")
	}
	web := func(part int) *httptest.ResponseRecorder {
		return f.call(t, admin.key, "POST", webPath, token, nonce, partRequest(part))
	}
	requireChatDownload(t, device(owner, 0), first)
	requireChatDownload(t, device(admin, 0), first)
	requireChatDownload(t, web(0), first)
	denied(device(other, 0))
	chatAdmin(t, admin, false)
	denied(device(admin, 1))
	denied(web(1))
	requireChatDownload(t, device(second, 1), last)
	if _, err := fixtureOwner.Exec(`UPDATE identity_devices SET active=false WHERE id=$1`, owner.session.DeviceID); err != nil {
		t.Fatal(err)
	}
	denied(device(owner, 0))
	denied(device(owner, 1))
	denied(device(other, 1))
	// A second authorized device can still read the same immutable attachment.
	requireChatDownload(t, device(second, 0), first)
	requireChatDownload(t, device(second, 1), last)
}

func TestChatUploadLimitsExpiryQuotaAndMediaSignature(t *testing.T) {
	f, c := chatSetup(t)
	id := chatSelf(t, f, c)
	data := []byte("not an image")
	upload := chatBegin(t, f, c, id, chatID("a"), data, "image/jpeg", "photo")
	chatCall(t, f, c, "uploads/part", map[string]any{"upload": upload, "part": 0, "data": data, "sha256": supportchat.Hash(data)}, 200)
	chatCall(t, f, c, "uploads/complete", map[string]any{"upload": upload}, 409)
	chatCall(t, f, c, "uploads/part", map[string]any{"upload": upload, "part": 1, "data": data, "sha256": supportchat.Hash(data)}, 400)
	chatCall(t, f, c, "uploads/part", map[string]any{"upload": upload, "part": 0, "data": data, "sha256": strings.Repeat("0", 64)}, 400)
	chatCall(t, f, c, "uploads/cancel", map[string]any{"upload": upload}, 200)
	chatCall(t, f, c, "uploads/status", map[string]any{"upload": upload}, 403)
	for i := 1; i <= 8; i++ {
		chatBegin(t, f, c, id, fmt.Sprintf("%032x", i), data, "application/octet-stream", "file")
	}
	req := supportchat.UploadRequest{Conversation: id, ClientID: chatID("9"), Name: "fixture.bin", MIME: "application/octet-stream", Size: 1, SHA256: supportchat.Hash([]byte{1}), Kind: "file"}
	chatCall(t, f, c, "uploads/begin", req, 413)
	if _, e := fixtureOwner.Exec(`UPDATE chat_uploads SET expires_at=$1 WHERE sender=$2`, f.now.Unix()-1, c.owner); e != nil {
		t.Fatal(e)
	}
	chatCall(t, f, c, "uploads/begin", req, 200)
	var count int
	if e := fixtureOwner.QueryRow(`SELECT count(*) FROM chat_uploads WHERE sender=$1`, c.owner).Scan(&count); e != nil || count != 1 {
		t.Fatal("expired upload cleanup")
	}
	req.Size = supportchat.MaxFileBytes + 1
	req.ClientID = chatID("8")
	chatCall(t, f, c, "uploads/begin", req, 400)
	chatCall(t, f, c, "download", map[string]any{"attachment": chatID("0"), "part": 0}, 403)
	chatCall(t, f, c, "download", map[string]any{"attachment": chatID("0"), "part": 100}, 400)
}

func TestChatValidatesPlainTextAcrossAllUploadParts(t *testing.T) {
	f, client := chatSetup(t)
	conversation := chatSelf(t, f, client)
	text := append(bytes.Repeat([]byte{'x'}, supportchat.ChunkBytes), []byte("last line")...)
	opaque := bytes.Clone(text)
	opaque[supportchat.ChunkBytes+1] = 0
	for index, fixture := range []struct {
		name, mime string
		data       []byte
		status     int
	}{
		{"plain text with later zero byte", "text/plain", opaque, http.StatusConflict},
		{"plain text with clean parts", "text/plain", text, http.StatusOK},
		{"opaque file with a zero byte", "application/octet-stream", opaque, http.StatusOK},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			upload := chatBegin(t, f, client, conversation, fmt.Sprintf("%032x", index+1), fixture.data, fixture.mime, "file")
			for part, data := range [][]byte{fixture.data[:supportchat.ChunkBytes], fixture.data[supportchat.ChunkBytes:]} {
				chatCall(t, f, client, "uploads/part", map[string]any{
					"upload": upload, "part": part, "data": data, "sha256": supportchat.Hash(data),
				}, http.StatusOK)
			}
			chatCall(t, f, client, "uploads/complete", map[string]string{"upload": upload}, fixture.status)
			message := supportchat.SendRequest{
				Conversation: conversation,
				ClientID:     fmt.Sprintf("%032x", index+10),
				Attachments:  []string{upload},
			}
			chatCall(t, f, client, "send", message, fixture.status)
			part := map[string]any{"attachment": upload, "part": 1}
			if fixture.status != http.StatusOK {
				chatCall(t, f, client, "download", part, http.StatusForbidden)
				reply := chatCall(t, f, client, "messages", map[string]string{"conversation": conversation}, http.StatusOK)
				var history struct {
					Messages []supportchat.Message `json:"messages"`
					PeerRead int64                 `json:"peerRead"`
				}
				if err := identity.Decode(reply.Body.Bytes(), &history, true); err != nil || len(history.Messages) != 0 {
					t.Fatal("rejected attachment appeared in conversation")
				}
				return
			}
			reply := chatCall(t, f, client, "download", part, http.StatusOK)
			var chunk struct {
				Data   []byte `json:"data"`
				SHA256 string `json:"sha256"`
			}
			want := fixture.data[supportchat.ChunkBytes:]
			if err := identity.DecodeAttachmentChunk(reply.Body.Bytes(), &chunk); err != nil || !bytes.Equal(chunk.Data, want) || chunk.SHA256 != supportchat.Hash(want) {
				t.Fatal("published attachment bytes did not verify")
			}
		})
	}
}

func TestChatResumeAfterUnlinkedUploadExpires(t *testing.T) {
	f, client := chatSetup(t)
	conversation := chatSelf(t, f, client)
	data := []byte("synthetic draft attachment")
	begin := func() string {
		return chatBegin(t, f, client, conversation, chatID("a"), data, "text/plain", "file")
	}
	setExpiryBoundary := func(upload string) {
		t.Helper()
		if _, err := fixtureOwner.ExecContext(t.Context(), `UPDATE chat_uploads SET expires_at=$1 WHERE id=$2`, f.now.Unix(), upload); err != nil {
			t.Fatal(err)
		}
	}
	put := func(upload string) {
		t.Helper()
		chatCall(t, f, client, "uploads/part", map[string]any{"upload": upload, "part": 0, "data": data, "sha256": supportchat.Hash(data)}, http.StatusOK)
	}

	old := begin()
	put(old)
	setExpiryBoundary(old)
	chatCall(t, f, client, "uploads/status", map[string]string{"upload": old}, http.StatusForbidden)

	replacement := begin()
	if replacement == old {
		t.Fatal("expired upload was reused")
	}
	chatCall(t, f, client, "uploads/complete", map[string]string{"upload": replacement}, http.StatusConflict)
	put(replacement)
	chatCall(t, f, client, "uploads/complete", map[string]string{"upload": replacement}, http.StatusOK)
	message := supportchat.SendRequest{Conversation: conversation, ClientID: chatID("b"), Attachments: []string{replacement}}
	// A process may have sealed a draft just before losing connectivity.
	// Only the specific missing-upload response permits explicit reacquisition.
	setExpiryBoundary(replacement)
	missing := chatCall(t, f, client, "send", message, http.StatusConflict)
	if missing.Header().Get("Content-Type") != "text/plain; charset=utf-8" || missing.Body.String() != "chat_upload_incomplete\n" {
		t.Fatal("expired upload no longer has a distinct, unambiguous refusal")
	}
	stale := message
	renewed := begin()
	if renewed == old || renewed == replacement {
		t.Fatal("manual retry reused an expired upload")
	}
	put(renewed)
	chatCall(t, f, client, "uploads/complete", map[string]string{"upload": renewed}, http.StatusOK)
	replacement = renewed
	message.Attachments = []string{replacement}
	receipt := chatCall(t, f, client, "send", message, http.StatusOK)
	conflict := chatCall(t, f, client, "send", stale, http.StatusConflict)
	if conflict.Body.String() == missing.Body.String() {
		t.Fatal("a committed message conflict must not authorize reacquisition")
	}

	setExpiryBoundary(replacement)
	if got := begin(); got != replacement {
		t.Fatal("published attachment identity changed")
	}
	retried := chatCall(t, f, client, "send", message, http.StatusOK)
	if !bytes.Equal(receipt.Body.Bytes(), retried.Body.Bytes()) {
		t.Fatal("message replay changed the published receipt")
	}
}

func TestChatWebAdminRequiresSeparateVerifierLiveAuthorityAndNonce(t *testing.T) {
	f, user := chatSetup(t)
	id := chatSelf(t, f, user)
	admin := chatOther(t, f, "synthetic-admin")
	chatAdmin(t, admin, true)
	token := random()
	thumb, _ := identity.PublicJWK(&admin.key.PublicKey).Thumbprint()
	f.api.ChatVerifier = &verifier{principals: map[string]identity.Principal{token: {Issuer: f.grant.Issuer, Subject: "synthetic-admin", Thumbprint: thumb}}}
	body := []byte(`{}`)
	path := "/v1/admin/chat/inbox"
	r := f.call(t, admin.key, "POST", path, token, "", body)
	expect(t, r, 401)
	nonce := r.Header().Get("DPoP-Nonce")
	if nonce == "" {
		t.Fatal("web challenge")
	}
	expect(t, f.call(t, admin.key, "POST", path, token, nonce, body), 200)
	expect(t, f.call(t, admin.key, "POST", path, admin.session.AccessToken, nonce, body), 401)
	expect(t, f.call(t, user.key, "POST", path, token, nonce, body), 403)
	raw, _ := json.Marshal(map[string]any{"conversation": id})
	expect(t, f.call(t, admin.key, "POST", "/v1/admin/chat/messages", token, nonce, raw), 200)
	chatAdmin(t, admin, false)
	expect(t, f.call(t, admin.key, "POST", path, token, nonce, body), 403)
	f.api.ChatWebOrigin = "https://panel.example.invalid"
	request := httptest.NewRequest("OPTIONS", f.origin+path, nil)
	request.Header.Set("Origin", f.api.ChatWebOrigin)
	w := httptest.NewRecorder()
	f.api.ServeHTTP(w, request)
	if w.Code != 204 || w.Header().Get("Access-Control-Allow-Origin") != f.api.ChatWebOrigin || w.Header().Get("Access-Control-Allow-Credentials") != "" {
		t.Fatal("CORS boundary")
	}
	request.Header.Set("Origin", "https://other.example.invalid")
	w = httptest.NewRecorder()
	f.api.ServeHTTP(w, request)
	expect(t, w, 403)
}

func TestChatAdminAuthorityCannotCrossIssuersWithTheSameSubject(t *testing.T) {
	f, user := chatSetup(t)
	conversation := chatSelf(t, f, user)
	old := chatOther(t, f, "synthetic-admin")
	chatAdmin(t, old, true)
	grant := f.grant
	grant.Issuer = "https://id.example.invalid/realms/operators"
	grant.Subject = "synthetic-admin"
	if e := Authorize(context.Background(), fixtureOwner, grant, f.now); e != nil {
		t.Fatal(e)
	}
	admin := chatClient{key: key(t), owner: Owner(grant.Issuer, grant.Subject)}
	thumb, _ := identity.PublicJWK(&admin.key.PublicKey).Thumbprint()
	token := random()
	f.api.ChatVerifier = &verifier{principals: map[string]identity.Principal{token: {Issuer: grant.Issuer, Subject: grant.Subject, Thumbprint: thumb}}}
	path := "/v1/admin/chat/inbox"
	body := []byte(`{}`)
	// The same subject has authority only in the device issuer. Neither its
	// existing device session nor that grant authorizes the web issuer.
	expect(t, f.call(t, admin.key, "POST", path, token, "", body), 403)
	expect(t, f.call(t, old.key, "POST", path, old.session.AccessToken, "", body), 401)
	chatAdmin(t, admin, true)
	r := f.call(t, admin.key, "POST", path, token, "", body)
	expect(t, r, 401)
	nonce := r.Header().Get("DPoP-Nonce")
	if nonce == "" {
		t.Fatal("missing web challenge")
	}
	expect(t, f.call(t, admin.key, "POST", path, token, nonce, body), 200)
	raw, e := json.Marshal(map[string]any{"conversation": conversation})
	if e != nil {
		t.Fatal(e)
	}
	expect(t, f.call(t, admin.key, "POST", "/v1/admin/chat/messages", token, nonce, raw), 200)
	chatAdmin(t, admin, false)
	expect(t, f.call(t, admin.key, "POST", path, token, nonce, body), 403)
	// Withdrawing the web grant leaves ordinary device access intact.
	chatCall(t, f, user, "messages", map[string]any{"conversation": conversation}, 200)
}

func TestChatConcurrentIdempotencyAndReplay(t *testing.T) {
	f, c := chatSetup(t)
	id := chatSelf(t, f, c)
	req := supportchat.SendRequest{Conversation: id, ClientID: chatID("a"), Text: "one"}
	raw, _ := json.Marshal(req)
	var wg sync.WaitGroup
	responses := make(chan *httptest.ResponseRecorder, 8)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			responses <- f.call(t, c.key, "POST", "/v1/chat/send", c.session.AccessToken, c.session.Nonce, raw)
		}()
	}
	wg.Wait()
	close(responses)
	first := ""
	for r := range responses {
		if r.Code == 503 {
			if r.Body.String() != "capacity_unavailable\n" {
				t.Fatal("unexpected overload")
			}
			// Bounded admission is intentional. Retry the same message with a fresh
			// proof after capacity returns, never manufacture a second client ID.
			r = f.call(t, c.key, "POST", "/v1/chat/send", c.session.AccessToken, c.session.Nonce, raw)
		}
		expect(t, r, 200)
		if first == "" {
			first = r.Body.String()
		} else if first != r.Body.String() {
			t.Fatal("concurrent duplicate")
		}
	}
	body := []byte(`{}`)
	proof := signed(t, c.key, "POST", f.origin+"/v1/chat/self", c.session.AccessToken, c.session.Nonce, body, f.now)
	expect(t, f.rawCall("POST", "/v1/chat/self", c.session.AccessToken, proof, body), 200)
	expect(t, f.rawCall("POST", "/v1/chat/self", c.session.AccessToken, proof, body), 401)
	f.api.ChatEnabled = false
	chatCall(t, f, c, "self", struct{}{}, 404)
}

// AC92 checks idempotency across two devices of one authenticated account.
// Capture the first replies as witnesses only. A retry must work from the
// original request alone, including after a database restore and API restart.
func TestChatTwoDevicesConcurrentReplayConflictAndSQLRestore(t *testing.T) {
	f, a := chatSetup(t)
	k := key(t)
	session, _, _ := f.register(t, k)
	b := chatClient{k, session, a.owner}
	thread := chatSelf(t, f, a)
	if a.session.DeviceID == b.session.DeviceID || chatSelf(t, f, b) != thread {
		t.Fatal("expected two devices of one account")
	}

	pair := func(x, y supportchat.SendRequest) [2]*httptest.ResponseRecorder {
		t.Helper()
		const path = "/v1/chat/send"
		ctx := t.Context()
		var wg sync.WaitGroup
		defer wg.Wait() // Release the lock first if the test fails.
		lock, err := fixtureOwner.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer lock.Rollback()
		var owner string
		if err = lock.QueryRowContext(ctx, `SELECT owner FROM identity_accounts WHERE owner=$1 FOR UPDATE`, a.owner).Scan(&owner); err != nil {
			t.Fatal(err)
		}
		var replies [2]*httptest.ResponseRecorder
		requests := [2]supportchat.SendRequest{x, y}
		for i, c := range [2]chatClient{a, b} {
			raw, err := json.Marshal(requests[i])
			if err != nil {
				t.Fatal(err)
			}
			proof := signed(t, c.key, "POST", f.origin+path, c.session.AccessToken, c.session.Nonce, raw, f.now)
			wg.Go(func() {
				replies[i] = f.rawCall("POST", path, c.session.AccessToken, proof, raw)
			})
		}
		// Observe two real API transactions waiting on the account lock.
		// A start signal alone would also permit sequential execution.
		deadline := time.Now().Add(6 * time.Second)
		for {
			var waiting int
			if err = fixtureOwner.QueryRowContext(ctx, `SELECT count(*) FROM pg_stat_activity
			 WHERE datname=current_database() AND usename='syn443_identity_api'
			 AND state='active' AND wait_event_type='Lock'
			 AND query LIKE 'SELECT enabled,device_limit,valid_until,grant_hash FROM identity_accounts%FOR UPDATE'`).Scan(&waiting); err != nil {
				t.Fatal(err)
			}
			if waiting == 2 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("chat sends did not overlap on the account lock")
			}
			time.Sleep(10 * time.Millisecond)
		}
		if err = lock.Commit(); err != nil {
			t.Fatal(err)
		}
		wg.Wait()
		return replies
	}
	msg := func(id, text string) supportchat.SendRequest {
		return supportchat.SendRequest{Conversation: thread, ClientID: chatID(id), Text: text}
	}
	first := msg("a", "duplicate")
	duplicate := pair(first, first)
	for _, r := range duplicate {
		expect(t, r, http.StatusOK)
	}
	if !bytes.Equal(duplicate[0].Body.Bytes(), duplicate[1].Body.Bytes()) {
		t.Fatal("same owner and client ID returned two receipts")
	}

	winner, loser := msg("b", "left"), msg("b", "right")
	conflict := pair(winner, loser)
	if conflict[1].Code == http.StatusOK {
		winner, loser = loser, winner
		conflict[0], conflict[1] = conflict[1], conflict[0]
	}
	expect(t, conflict[0], http.StatusOK)
	expect(t, conflict[1], http.StatusConflict)
	var reason struct {
		Code string `json:"code"`
	}
	if err := identity.Decode(conflict[1].Body.Bytes(), &reason, true); err != nil || reason.Code != "idempotency_conflict" {
		t.Fatal("changed payload did not cause an idempotency conflict", err)
	}

	left, right := msg("c", "third"), msg("d", "fourth")
	independent := pair(left, right)
	for _, r := range independent {
		expect(t, r, http.StatusOK)
	}
	receipts := []struct {
		request supportchat.SendRequest
		reply   *httptest.ResponseRecorder
	}{{first, duplicate[0]}, {winner, conflict[0]}, {left, independent[0]}, {right, independent[1]}}
	bySeq := map[int64]supportchat.Message{}
	for i, row := range receipts {
		var m supportchat.Message
		if err := identity.Decode(row.reply.Body.Bytes(), &m, true); err != nil || m.ID == "" || m.Sender != a.owner ||
			m.Conversation != thread || m.ClientID != row.request.ClientID || m.Text != row.request.Text ||
			m.Sequence < 1 || m.Sequence > 4 || (i < 2 && m.Sequence != int64(i+1)) {
			t.Fatal("invalid publication receipt", err)
		}
		bySeq[m.Sequence] = m
	}
	if len(bySeq) != 4 {
		t.Fatal("duplicate or missing sequence")
	}

	history := func(c chatClient) []byte {
		t.Helper()
		r := chatCall(t, f, c, "messages", map[string]string{"conversation": thread}, http.StatusOK)
		var page struct {
			Messages []supportchat.Message `json:"messages"`
			PeerRead int64                 `json:"peerRead"`
		}
		if err := identity.Decode(r.Body.Bytes(), &page, true); err != nil || len(page.Messages) != 4 {
			t.Fatal("wrong history length", err)
		}
		// The two distinct sends may arrive in either order. The server
		// assigns their sequence and returns the most recent message first.
		for i, m := range page.Messages {
			want := bySeq[int64(4-i)]
			if m.Sequence != want.Sequence || m.ID != want.ID || m.ClientID != want.ClientID || m.Text != want.Text {
				t.Fatal("history order differs from committed receipts")
			}
		}
		return r.Body.Bytes()
	}
	before := history(a)
	restored := restoreFixture(t)
	chatCall(t, f, a, "send", msg("e", "outside snapshot"), http.StatusOK)
	store, err := NewStore(restored, f.encryption)
	if err != nil {
		t.Fatal(err)
	}
	api, err := NewAPI(store, f.v, f.origin, f.api.Roots, false)
	if err != nil {
		t.Fatal(err)
	}
	api.Clock = f.api.Clock
	api.ChatEnabled = true
	f.api = api
	for _, c := range []chatClient{a, b} {
		for _, row := range receipts {
			retry := chatCall(t, f, c, "send", row.request, http.StatusOK)
			if !bytes.Equal(retry.Body.Bytes(), row.reply.Body.Bytes()) {
				t.Fatal("lost receipt was not recovered exactly")
			}
		}
		chatCall(t, f, c, "send", loser, http.StatusConflict)
		if !bytes.Equal(before, history(c)) {
			t.Fatal("restored history changed")
		}
	}
	sent := chatCall(t, f, b, "send", msg("f", "after restore"), http.StatusOK)
	var next supportchat.Message
	if err := identity.Decode(sent.Body.Bytes(), &next, true); err != nil || next.Sequence != 5 {
		t.Fatal("retry or conflict consumed a sequence", err)
	}
}

func TestChatHTTPBoundariesDoNotReachSQLOrAcceptForeignOrigins(t *testing.T) {
	f, c := chatSetup(t)
	call := func(method, path, body string, change func(*http.Request)) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.RemoteAddr = "192.0.2.17:1234"
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "DPoP "+c.session.AccessToken)
		req.Header.Set("DPoP", "invalid")
		if change != nil {
			change(req)
		}
		w := httptest.NewRecorder()
		f.api.ServeHTTP(w, req)
		return w
	}
	expect(t, call("POST", "/v1/chat/unknown", "{}", nil), 404)
	expect(t, call("GET", "/v1/chat/self", "{}", nil), 401)
	expect(t, call("POST", "/v1/chat/self", "{}", func(r *http.Request) { r.Header.Set("Origin", "https://foreign.example.invalid") }), 403)
	expect(t, call("POST", "/v1/chat/self", "{}", func(r *http.Request) { r.Header.Add("Authorization", "DPoP duplicate") }), 401)
	expect(t, call("POST", "/v1/chat/self", "{}", func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+c.session.AccessToken) }), 401)
	expect(t, call("POST", "/v1/chat/self", strings.Repeat("x", 32769), nil), 413)
	expect(t, call("POST", "/v1/chat/uploads/part", strings.Repeat("x", 352*1024+1), nil), 413)
	expect(t, call("POST", "/v1/chat/self", "{}", nil), 401)
	expect(t, call("POST", "/v1/chat/self", "{}", func(r *http.Request) { r.RemoteAddr = "invalid" }), 401)
	for range cap(f.api.chatSlots) {
		f.api.chatSlots <- struct{}{}
	}
	expect(t, call("POST", "/v1/chat/self", "{}", nil), 503)
	for range cap(f.api.chatSlots) {
		<-f.api.chatSlots
	}
	path := "/v1/admin/chat/self"
	raw := []byte(`{}`)
	expect(t, f.rawCall("POST", path, c.session.AccessToken, signed(t, c.key, "POST", f.origin+path, c.session.AccessToken, "", raw, f.now), raw), 403)
	chatCall(t, f, c, "send", supportchat.SendRequest{Conversation: chatID("a"), ClientID: chatID("b"), Text: ""}, 400)
}
