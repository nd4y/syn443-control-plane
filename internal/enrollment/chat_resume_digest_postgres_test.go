//go:build postgres

package enrollment

import (
	"bytes"
	"net/http"
	"slices"
	"testing"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/supportchat"
)

func TestChatResumedUploadRejectsWrongWholeFileDigestBeforePublication(t *testing.T) {
	f, sender := chatSetup(t)
	conversation := chatSelf(t, f, sender)
	data := append(bytes.Repeat([]byte{'x'}, supportchat.ChunkBytes), []byte("abc")...)
	first, last := data[:supportchat.ChunkBytes], data[supportchat.ChunkBytes:]
	begin := func() string {
		t.Helper()
		return chatBegin(t, f, sender, conversation, chatID("a"), data, "application/octet-stream", "file")
	}
	part := func(upload string, index int, chunk []byte) {
		t.Helper()
		chatCall(t, f, sender, "uploads/part", map[string]any{
			"upload": upload, "part": index, "data": chunk, "sha256": supportchat.Hash(chunk),
		}, http.StatusOK)
	}
	upload := begin()
	part(upload, 0, first)

	// Recreate the store before resuming. The reservation and accepted part
	// must survive independently of any state kept by the first handler.
	store, err := NewStore(fixtureAPI, f.encryption)
	if err != nil {
		t.Fatal(err)
	}
	f.api.Store = store
	handle := map[string]string{"upload": upload}
	reply := chatCall(t, f, sender, "uploads/status", handle, http.StatusOK)
	var status struct {
		Attachment supportchat.Attachment `json:"attachment"`
		Complete   *bool                  `json:"complete"`
		Parts      []int                  `json:"parts"`
	}
	if identity.Decode(reply.Body.Bytes(), &status, true) != nil || status.Complete == nil || *status.Complete ||
		status.Attachment.ID != upload || status.Attachment.SHA256 != supportchat.Hash(data) ||
		status.Attachment.Size != int64(len(data)) || !slices.Equal(status.Parts, []int{0}) {
		t.Fatal("resume lost the original file digest or accepted parts")
	}

	// The replacement is the correct length and has a valid per-part digest.
	// Only checking the complete file against the reservation can reject it.
	part(upload, 1, []byte("abd"))
	message := supportchat.SendRequest{Conversation: conversation, ClientID: chatID("b"), Attachments: []string{upload}}
	refused := chatCall(t, f, sender, "uploads/complete", handle, http.StatusConflict)
	if refused.Body.String() != "chat_upload_incomplete\n" {
		t.Fatal("incorrect whole-file digest did not reject completion")
	}
	if sent := chatCall(t, f, sender, "send", message, http.StatusConflict); sent.Body.String() != "chat_upload_incomplete\n" {
		t.Fatal("failed upload must not be publishable")
	}
	var next, messages, parts int
	var complete, linked bool
	err = fixtureOwner.QueryRowContext(t.Context(), `SELECT c.next_seq, u.complete, u.message_id IS NOT NULL,
        (SELECT count(*) FROM chat_messages WHERE conversation=c.id),
        (SELECT count(*) FROM chat_chunks WHERE upload=u.id)
        FROM chat_conversations c JOIN chat_uploads u ON u.conversation=c.id
        WHERE c.id=$1 AND u.id=$2`, conversation, upload).Scan(&next, &complete, &linked, &messages, &parts)
	if err != nil || next != 1 || complete || linked || messages != 0 || parts != 2 {
		t.Fatal("digest failure changed the reservation or published a message")
	}
	chatCall(t, f, sender, "download", map[string]any{"attachment": upload, "part": 1}, http.StatusForbidden)

	// Parts are immutable. Cancel only the invalid reservation, then retry
	// with the same file and message client IDs and the original data.
	chatCall(t, f, sender, "uploads/cancel", handle, http.StatusOK)
	fresh := begin()
	if fresh == upload {
		t.Fatal("cancelled upload was reused")
	}
	part(fresh, 0, first)
	part(fresh, 1, last)
	chatCall(t, f, sender, "uploads/complete", map[string]string{"upload": fresh}, http.StatusOK)
	message.Attachments = []string{fresh}
	sent := chatCall(t, f, sender, "send", message, http.StatusOK)
	var receipt supportchat.Message
	if identity.Decode(sent.Body.Bytes(), &receipt, true) != nil || receipt.ClientID != message.ClientID ||
		receipt.Conversation != conversation || receipt.Sequence != 1 || len(receipt.Attachments) != 1 ||
		receipt.Attachments[0].ID != fresh || receipt.Attachments[0].SHA256 != supportchat.Hash(data) {
		t.Fatal("retry did not publish the original file under the first sequence")
	}
	for index, chunk := range [][]byte{first, last} {
		r := chatCall(t, f, sender, "download", map[string]any{"attachment": fresh, "part": index}, http.StatusOK)
		requireChatDownload(t, r, chunk)
	}
}
