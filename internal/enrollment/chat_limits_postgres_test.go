//go:build postgres

package enrollment

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/supportchat"
)

func installChatUploadLimits(t *testing.T, limits supportchat.UploadLimits) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	old, revision, err := supportchat.CurrentUploadLimits(ctx, fixtureOwner)
	if err != nil {
		t.Fatal(err)
	}
	active, err := supportchat.ConfigureUploadLimits(ctx, fixtureOwner, revision, limits)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		// t.Context is already cancelled when cleanup starts. Restore only our own revision.
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()
		restored, err := supportchat.ConfigureUploadLimits(ctx, fixtureOwner, active, old)
		if err != nil {
			t.Errorf("restore upload limits: %v", err)
			return
		}
		if got, rev, err := supportchat.CurrentUploadLimits(ctx, fixtureOwner); err != nil || got != old || rev != restored {
			t.Error("restored upload limits did not match the original settings")
		}
	})
	if got, rev, err := supportchat.CurrentUploadLimits(ctx, fixtureOwner); err != nil || got != limits || rev != active {
		t.Fatal("upload limits did not take effect")
	}
}

func chatReservation(conversation, id string, data []byte) supportchat.UploadRequest {
	return supportchat.UploadRequest{Conversation: conversation, ClientID: chatID(id), Name: "synthetic.bin",
		MIME: "application/octet-stream", Kind: "file", Size: int64(len(data)), SHA256: supportchat.Hash(data)}
}

func requireChatQuota(t *testing.T, reply *httptest.ResponseRecorder) {
	t.Helper()
	if reply.Code != http.StatusRequestEntityTooLarge || reply.Body.String() != "chat_quota\n" {
		t.Fatal("expected a quota refusal, not a body-size or admission failure")
	}
}

func TestChatSharedUploadByteLimitSerializesLastReservation(t *testing.T) {
	checkLastChatReservation(t, supportchat.UploadLimits{
		PendingCount: 4, PendingBytes: 12, TotalBytes: 18, SharedCount: 8, SharedBytes: 5, LifetimeHours: 2,
	})
}

func TestChatSharedUploadCountLimitSerializesLastReservation(t *testing.T) {
	checkLastChatReservation(t, supportchat.UploadLimits{
		PendingCount: 4, PendingBytes: 12, TotalBytes: 18, SharedCount: 2, SharedBytes: 24, LifetimeHours: 2,
	})
}

func checkLastChatReservation(t *testing.T, limits supportchat.UploadLimits) {
	t.Helper()
	f, a := chatSetup(t)
	b := chatOther(t, f, "synthetic-upload-contender")
	clients := [2]chatClient{a, b}
	threads := [2]string{chatSelf(t, f, a), chatSelf(t, f, b)}
	installChatUploadLimits(t, limits)
	// Two bytes are already reserved. Either account can fit one more three-byte
	// file, but both together must exceed exactly one shared dimension.
	chatBegin(t, f, a, threads[0], chatID("a"), []byte("ab"), "application/octet-stream", "file")
	var requests [2]supportchat.UploadRequest
	var replies [2]*httptest.ResponseRecorder
	const path = "/v1/chat/uploads/begin"
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	defer wg.Wait() // Roll back the blocker first on failure. HTTP uses its own 10 s deadline.
	blocker, err := fixtureOwner.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Rollback()
	var one int
	if err := blocker.QueryRowContext(ctx, `SELECT 1 FROM chat_upload_limits WHERE singleton FOR UPDATE`).Scan(&one); err != nil {
		t.Fatal(err)
	}
	for i, c := range clients {
		requests[i] = chatReservation(threads[i], "b", []byte("xyz"))
		raw, err := json.Marshal(requests[i])
		if err != nil {
			t.Fatal(err)
		}
		proof := signed(t, c.key, http.MethodPost, f.origin+path, c.session.AccessToken, c.session.Nonce, raw, f.now)
		wg.Go(func() {
			replies[i] = f.rawCall(http.MethodPost, path, c.session.AccessToken, proof, raw)
		})
	}
	// Prove that these distinct authenticated transactions actually overlapped.
	for {
		var waiting int
		err := fixtureOwner.QueryRowContext(ctx, `SELECT count(*) FROM pg_stat_activity
			WHERE datname=current_database() AND usename='syn443_identity_api'
			AND state='active' AND wait_event_type='Lock'
			AND query ILIKE '%chat_upload_limits%FOR UPDATE%'`).Scan(&waiting)
		if err != nil {
			t.Fatalf("waiting for concurrent upload reservations: %v", err)
		}
		if waiting == 2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := blocker.Commit(); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	winner := 0
	if replies[1].Code == http.StatusOK {
		winner = 1
	}
	loser := 1 - winner
	if replies[winner].Code != http.StatusOK {
		t.Fatal("neither sender acquired the last shared reservation")
	}
	requireChatQuota(t, replies[loser])
	replay := chatCall(t, f, clients[winner], "uploads/begin", requests[winner], http.StatusOK)
	if !bytes.Equal(replay.Body.Bytes(), replies[winner].Body.Bytes()) {
		t.Fatal("full quota changed an existing reservation")
	}
	var status struct{ Attachment supportchat.Attachment }
	if json.Unmarshal(replay.Body.Bytes(), &status) != nil || status.Attachment.ID == "" {
		t.Fatal("missing reservation identity")
	}
	var count, size int64
	if err := fixtureOwner.QueryRowContext(t.Context(), `SELECT count(*),sum(size) FROM chat_uploads WHERE message_id IS NULL`).Scan(&count, &size); err != nil || count != 2 || size != 5 {
		t.Fatal("unexpected shared reservation usage after replay")
	}
	chatCall(t, f, clients[winner], "uploads/cancel", map[string]string{"upload": status.Attachment.ID}, http.StatusOK)
	replacement := chatBegin(t, f, clients[loser], threads[loser], chatID("b"), []byte("xyz"), "application/octet-stream", "file")
	if replacement == status.Attachment.ID {
		t.Fatal("cancelled reservation transferred to another sender")
	}
	chatCall(t, f, clients[winner], "uploads/status", map[string]string{"upload": replacement}, http.StatusForbidden)
}

func TestChatSenderUploadLimitsDistinguishPendingAndPublishedBytes(t *testing.T) {
	f, client := chatSetup(t)
	thread := chatSelf(t, f, client)
	installChatUploadLimits(t, supportchat.UploadLimits{
		PendingCount: 3, PendingBytes: 6, TotalBytes: 8, SharedCount: 9, SharedBytes: 24, LifetimeHours: 2,
	})
	begin := func(id, data string) string {
		t.Helper()
		return chatBegin(t, f, client, thread, chatID(id), []byte(data), "application/octet-stream", "file")
	}
	rejectOne := func() {
		t.Helper()
		req := chatReservation(thread, "f", []byte("x"))
		requireChatQuota(t, chatCall(t, f, client, "uploads/begin", req, http.StatusRequestEntityTooLarge))
	}
	ready := begin("a", "abc")
	data := []byte("abc")
	chatCall(t, f, client, "uploads/part", map[string]any{
		"upload": ready, "part": 0, "data": data, "sha256": supportchat.Hash(data),
	}, http.StatusOK)
	chatCall(t, f, client, "uploads/complete", map[string]string{"upload": ready}, http.StatusOK)
	pending := begin("b", "def")
	rejectOne() // 7 pending bytes, only 2 reservations and 7 total bytes.
	chatCall(t, f, client, "send", supportchat.SendRequest{
		Conversation: thread, ClientID: chatID("c"), Attachments: []string{ready},
	}, http.StatusOK)
	last := begin("d", "gh") // 5 pending bytes, exactly 8 total including the published file.
	rejectOne()              // 6 pending bytes would fit, 9 total bytes would not.
	for _, id := range []string{pending, last} {
		chatCall(t, f, client, "uploads/cancel", map[string]string{"upload": id}, http.StatusOK)
	}
	for _, id := range []string{"1", "2", "3"} {
		begin(id, "x")
	}
	rejectOne() // Four pending reservations would fit both byte limits.
}

func TestChatUploadLimitsReductionPreservesReservationsAndLifetime(t *testing.T) {
	f, client := chatSetup(t)
	thread := chatSelf(t, f, client)
	data := bytes.Repeat([]byte{42}, supportchat.ChunkBytes+1)
	part := data[:supportchat.ChunkBytes]
	request := chatReservation(thread, "a", data)
	id := chatBegin(t, f, client, thread, request.ClientID, data, request.MIME, request.Kind)
	chatCall(t, f, client, "uploads/part", map[string]any{
		"upload": id, "part": 0, "data": part, "sha256": supportchat.Hash(part),
	}, http.StatusOK)
	checkStored := func() {
		t.Helper()
		var created, expires int64
		var stored []byte
		var hash string
		err := fixtureOwner.QueryRowContext(t.Context(), `SELECT u.created_at,u.expires_at,c.data,c.sha256
			FROM chat_uploads u JOIN chat_chunks c ON c.upload=u.id
			WHERE u.id=$1 AND u.sender=$2 AND u.client_id=$3 AND u.size=$4
			AND u.message_id IS NULL AND NOT u.complete AND c.part=0`,
			id, client.owner, request.ClientID, request.Size).Scan(&created, &expires, &stored, &hash)
		if err != nil || created != f.now.Unix() || expires != f.now.Add(24*time.Hour).Unix() ||
			!bytes.Equal(stored, part) || hash != supportchat.Hash(part) {
			t.Fatal("original upload lifetime or stored part changed", err)
		}
	}
	checkStored()
	// The new pending allowance is below the reservation. Neither the total
	// nor the shared capacity or counts would reject another one-byte file.
	installChatUploadLimits(t, supportchat.UploadLimits{
		PendingCount: 2, PendingBytes: request.Size - 1, TotalBytes: request.Size + 1,
		SharedCount: 2, SharedBytes: request.Size + 1, LifetimeHours: 1,
	})
	if n, err := supportchat.PruneExpiredUploads(t.Context(), fixtureOwner, f.now.Add(time.Hour)); err != nil || n != 0 {
		t.Fatal("shorter lifetime pruned a prior reservation", err)
	}
	requireChatQuota(t, chatCall(t, f, client, "uploads/begin", chatReservation(thread, "b", []byte("x")), http.StatusRequestEntityTooLarge))
	replay := chatCall(t, f, client, "uploads/begin", request, http.StatusOK)
	var status struct {
		Attachment supportchat.Attachment
		Complete   bool
		Parts      []int
	}
	if json.Unmarshal(replay.Body.Bytes(), &status) != nil || status.Attachment.ID != id || status.Complete ||
		len(status.Parts) != 1 || status.Parts[0] != 0 {
		t.Fatal("retry did not return the original partially uploaded file")
	}
	checkStored()
	chatCall(t, f, client, "uploads/cancel", map[string]string{"upload": id}, http.StatusOK)
	next := chatBegin(t, f, client, thread, chatID("b"), []byte("x"), request.MIME, request.Kind)
	var expires int64
	if err := fixtureOwner.QueryRowContext(t.Context(), `SELECT expires_at FROM chat_uploads WHERE id=$1`, next).Scan(&expires); err != nil ||
		expires != f.now.Add(time.Hour).Unix() {
		t.Fatal("new reservation did not use the reduced lifetime", err)
	}
}

func TestChatUploadLifetimeKeepsExpiredForeignBytesUntilPruned(t *testing.T) {
	f, a := chatSetup(t)
	b := chatOther(t, f, "synthetic-upload-after-expiry")
	first, second := chatSelf(t, f, a), chatSelf(t, f, b)
	limits := supportchat.UploadLimits{
		PendingCount: 4, PendingBytes: 9, TotalBytes: 18, SharedCount: 8, SharedBytes: 3, LifetimeHours: 2,
	}
	installChatUploadLimits(t, limits)
	data := []byte("abc")
	id := chatBegin(t, f, a, first, chatID("a"), data, "application/octet-stream", "file")
	chatCall(t, f, a, "uploads/part", map[string]any{
		"upload": id, "part": 0, "data": data, "sha256": supportchat.Hash(data),
	}, http.StatusOK)
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	var created, expires int64
	if err := fixtureOwner.QueryRowContext(ctx, `SELECT created_at,expires_at FROM chat_uploads WHERE id=$1`, id).Scan(&created, &expires); err != nil ||
		created != f.now.Unix() || expires-created != limits.LifetimeHours*3600 {
		t.Fatal("reservation lifetime does not match the configured hours")
	}
	// Age only this synthetic reservation so the device sessions stay valid.
	if _, err := fixtureOwner.ExecContext(ctx, `UPDATE chat_uploads SET created_at=$2,expires_at=$3 WHERE id=$1`,
		id, created-(expires-created), created); err != nil {
		t.Fatal(err)
	}
	if n, err := supportchat.PruneExpiredUploads(ctx, fixtureOwner, f.now.Add(-time.Second)); err != nil || n != 0 {
		t.Fatal("upload pruned before expiry")
	}
	chatCall(t, f, a, "uploads/status", map[string]string{"upload": id}, http.StatusForbidden)
	requireChatQuota(t, chatCall(t, f, b, "uploads/begin", chatReservation(second, "b", data), http.StatusRequestEntityTooLarge))
	if n, err := supportchat.PruneExpiredUploads(ctx, fixtureOwner, f.now); err != nil || n != 1 {
		t.Fatal("expired foreign upload did not remain charged until cleanup")
	}
	var chunks int
	if err := fixtureOwner.QueryRowContext(ctx, `SELECT count(*) FROM chat_chunks WHERE upload=$1`, id).Scan(&chunks); err != nil || chunks != 0 {
		t.Fatal("expired upload bytes survived cleanup")
	}
	chatBegin(t, f, b, second, chatID("b"), data, "application/octet-stream", "file")
}
