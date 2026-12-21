//go:build postgres

package enrollment

import (
	"bytes"
	"encoding/json"
	"net/http"
	"reflect"
	"testing"

	"github.com/nd4y/syn443-control-plane/internal/supportchat"
)

func TestChatTwoAttachmentSendRejectsIncompleteOrForeignUploadBeforeAtomicReplay(t *testing.T) {
	f, sender := chatSetup(t)
	conversation := chatSelf(t, f, sender)
	admin := chatOther(t, f, "synthetic-attachment-admin")
	chatAdmin(t, admin, true)

	begin := func(client chatClient, id string, data []byte) string {
		t.Helper()
		return chatBegin(t, f, client, conversation, chatID(id), data, "application/octet-stream", "file")
	}
	part := func(client chatClient, upload string, index int, data []byte, status int) {
		t.Helper()
		chatCall(t, f, client, "uploads/part", map[string]any{
			"upload": upload, "part": index, "data": data, "sha256": supportchat.Hash(data),
		}, status)
	}
	firstData := []byte("first attachment")
	first := begin(sender, "a", firstData)
	part(sender, first, 0, firstData, http.StatusOK)
	chatCall(t, f, sender, "uploads/complete", map[string]string{"upload": first}, http.StatusOK)

	head := bytes.Repeat([]byte{37}, supportchat.ChunkBytes)
	tail := []byte("own tail")
	second := begin(sender, "b", append(head, tail...))
	part(sender, second, 0, head, http.StatusOK)
	// Same conversation and client file ID, but a different sender.
	foreignData := []byte("foreign!")
	foreign := begin(admin, "b", foreignData)
	part(admin, foreign, 0, foreignData, http.StatusOK)
	chatCall(t, f, admin, "uploads/complete", map[string]string{"upload": foreign}, http.StatusOK)
	part(admin, second, 1, foreignData, http.StatusForbidden)

	request := supportchat.SendRequest{Conversation: conversation, ClientID: chatID("c"),
		Text: "two files", Attachments: []string{first, second}}
	checkState := func(want int, receipt supportchat.Message) {
		t.Helper()
		var next, messages, reservations, linked int
		err := fixtureOwner.QueryRow(`SELECT c.next_seq,
			(SELECT count(*) FROM chat_messages WHERE conversation=c.id),
			count(u.id), count(u.message_id)
			FROM chat_conversations c LEFT JOIN chat_uploads u ON u.conversation=c.id
			WHERE c.id=$1 GROUP BY c.id,c.next_seq`, conversation).Scan(&next, &messages, &reservations, &linked)
		if err != nil || next != want+1 || messages != want || reservations != 3 || linked != 2*want {
			t.Fatal("unexpected message, attachment link or sequence state")
		}
		page := chatCall(t, f, admin, "messages", map[string]string{"conversation": conversation}, http.StatusOK)
		var history struct {
			Messages []supportchat.Message `json:"messages"`
		}
		if json.Unmarshal(page.Body.Bytes(), &history) != nil || history.Messages == nil || len(history.Messages) != want ||
			want == 1 && !reflect.DeepEqual(history.Messages[0], receipt) {
			t.Fatal("recipient history does not match the committed batch")
		}
	}
	for _, id := range []string{second, foreign} {
		attempt := request
		attempt.Attachments = []string{first, id}
		refusal := chatCall(t, f, sender, "send", attempt, http.StatusConflict)
		if refusal.Body.String() != "chat_upload_incomplete\n" {
			t.Fatal("partial and foreign attachments must have the same opaque refusal")
		}
		checkState(0, supportchat.Message{})
		for _, upload := range []string{first, second, foreign} {
			chatCall(t, f, admin, "download", map[string]any{"attachment": upload, "part": 0}, http.StatusForbidden)
		}
	}

	part(sender, second, 1, tail, http.StatusOK)
	chatCall(t, f, sender, "uploads/complete", map[string]string{"upload": second}, http.StatusOK)
	sent := chatCall(t, f, sender, "send", request, http.StatusOK)
	var receipt supportchat.Message
	if json.Unmarshal(sent.Body.Bytes(), &receipt) != nil || receipt.ID == "" || receipt.ClientID != request.ClientID ||
		receipt.Conversation != conversation || receipt.Sequence != 1 || len(receipt.Attachments) != 2 {
		t.Fatal("missing or incorrect two-file receipt")
	}
	expected := map[string]string{first: supportchat.Hash(firstData), second: supportchat.Hash(append(head, tail...))}
	for _, attachment := range receipt.Attachments {
		if hash, ok := expected[attachment.ID]; !ok || hash != attachment.SHA256 {
			t.Fatal("receipt contains an unexpected attachment or digest")
		}
		delete(expected, attachment.ID)
	}
	checkState(1, receipt)
	replay := chatCall(t, f, sender, "send", request, http.StatusOK)
	if !bytes.Equal(sent.Body.Bytes(), replay.Body.Bytes()) {
		t.Fatal("replayed message changed its receipt")
	}
	checkState(1, receipt)
	download := func(upload string, index int, data []byte) {
		t.Helper()
		r := chatCall(t, f, admin, "download", map[string]any{"attachment": upload, "part": index}, http.StatusOK)
		requireChatDownload(t, r, data)
	}
	download(first, 0, firstData)
	download(second, 0, head)
	download(second, 1, tail)
	chatCall(t, f, sender, "download", map[string]any{"attachment": foreign, "part": 0}, http.StatusForbidden)
}
