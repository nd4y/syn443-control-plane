package netbirdapi

import (
	"context"
	"net/http"
	"sync/atomic"
	"testing"
	"time"
)

func TestRevocationRequiresAccountBoundAbsenceAfterDelete(t *testing.T) {
	for _, target := range []string{"key", "audited-peer", "saved-peer"} {
		for _, scenario := range []string{"removed", "concurrent-removal", "still-visible", "stale-delete-not-found", "read-denied", "read-unavailable", "switched-account", "missing-account"} {
			t.Run(target+"/"+scenario, func(t *testing.T) {
				path := "/api/peers/peer-owned"
				if target == "key" {
					path = "/api/setup-keys/key-a"
				}
				var accounts, reads, deletes atomic.Int32
				c, _, _ := fixture(t, func(w http.ResponseWriter, r *http.Request) {
					switch r.Method + " " + r.URL.Path {
					case "GET /api/accounts":
						accounts.Add(1)
						account := "account-a"
						if deletes.Load() > 0 {
							switch scenario {
							case "switched-account":
								account = "foreign"
							case "missing-account":
								w.WriteHeader(http.StatusNotFound)
								return
							}
						}
						writeJSON(w, []map[string]string{{"id": account}})
					case "GET /api/events/audit":
						if target != "audited-peer" {
							t.Error("unexpected audit lookup")
						}
						writeJSON(w, []auditEvent{ownedEvent()})
					case "DELETE " + path:
						if reads.Load() != 1 || accounts.Load() != 1 || deletes.Add(1) != 1 {
							t.Error("unverified or duplicate delete")
						}
						if scenario == "concurrent-removal" || scenario == "stale-delete-not-found" {
							w.WriteHeader(http.StatusNotFound)
							return
						}
						w.WriteHeader(http.StatusNoContent)
					case "GET " + path:
						reads.Add(1)
						if deletes.Load() > 0 {
							if accounts.Load() != 2 {
								t.Error("object checked before account")
							}
							switch scenario {
							case "removed", "concurrent-removal":
								w.WriteHeader(http.StatusNotFound)
								return
							case "read-denied":
								w.WriteHeader(http.StatusForbidden)
								return
							case "read-unavailable":
								w.WriteHeader(http.StatusServiceUnavailable)
								return
							}
						}
						if target == "key" {
							writeJSON(w, keyExample())
						} else {
							writeJSON(w, map[string]any{"id": "peer-owned", "created_at": now})
						}
					default:
						t.Error("unexpected resource")
						w.WriteHeader(http.StatusBadRequest)
					}
				})
				var err error
				switch target {
				case "key":
					err = c.RevokeOwned(context.Background(), tag(), "key-a")
				case "audited-peer":
					err = c.RevokeOwnedPeer(context.Background(), tag(), "key-a", now, now.Add(time.Hour))
				case "saved-peer":
					err = c.RevokeVerifiedPeer(context.Background(), PeerOwnership{
						ResourceID: c.config.ResourceID, AccountID: c.config.AccountID,
						PeerID: "peer-owned", SetupKeyID: "key-a", OperationName: "syn443-" + tag(),
						EventID: "event-a", RegisteredAt: now, CreatedAt: now,
					})
				}
				if scenario == "removed" || scenario == "concurrent-removal" {
					if err != nil {
						t.Fatal("confirmed absence failed", err)
					}
				} else if wantError(t, err, true).Code != "revocation_unconfirmed" {
					t.Fatal("uncertain cleanup misclassified")
				}
				wantReads := int32(2)
				if scenario == "switched-account" || scenario == "missing-account" {
					wantReads = 1
				}
				if deletes.Load() != 1 || accounts.Load() != 2 || reads.Load() != wantReads {
					t.Fatal("unexpected mutation or confirmation count")
				}
			})
		}
	}
}
