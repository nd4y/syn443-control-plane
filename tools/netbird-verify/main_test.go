package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/netbirdapi"
)

// Every credential, account, group, key and peer below is synthetic.
const fixtureSecret = "11111111-2222-3333-4444-555555555555"

var fixtureNow = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

func fixtureOwner() ownerInput {
	return ownerInput{SchemaVersion: 1, AccountID: "fixture-account", Token: strings.Repeat("v", 32), OperationTag: base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32)), Groups: []string{"fixture-group"}}
}
func fixtureCommands() []command {
	return []command{{Action: "prepare"}, {Action: "reconcile", ExpectedPeerID: "fixture-peer"}, {Action: "disable"}, {Action: "delete-peer"}, {Action: "delete-key"}}
}
func frames(owner ownerInput, commands []command) string {
	var b strings.Builder
	encoder := json.NewEncoder(&b)
	encoder.Encode(owner)
	for _, c := range commands {
		encoder.Encode(c)
	}
	return b.String()
}
func decodedReplies(t *testing.T, raw []byte) []reply {
	t.Helper()
	var result []reply
	decoder := json.NewDecoder(bytes.NewReader(raw))
	for {
		var item reply
		err := decoder.Decode(&item)
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal("invalid closed fixture output")
		}
		result = append(result, item)
	}
	return result
}

type fakeProvider struct {
	owner        ownerInput
	key          netbirdapi.SetupKey
	proof        netbirdapi.PeerOwnership
	calls        []string
	unknown      string
	foreign      bool
	existing     bool
	inspectDrift bool
	closed       bool
}

func fakeClient() *fakeProvider {
	owner := fixtureOwner()
	return &fakeProvider{owner: owner, key: netbirdapi.SetupKey{ID: "fixture-key", Name: "syn443-" + owner.OperationTag, Type: "one-off", UsageLimit: 1, Groups: owner.Groups, Expires: fixtureNow.Add(24 * time.Hour), Valid: true}, proof: netbirdapi.PeerOwnership{ResourceID: resourceID, AccountID: owner.AccountID, PeerID: "fixture-peer", SetupKeyID: "fixture-key", OperationName: "syn443-" + owner.OperationTag, EventID: "fixture-event", RegisteredAt: fixtureNow.Add(time.Second), CreatedAt: fixtureNow}}
}
func (f *fakeProvider) CreateOneOff(context.Context, string, []string, time.Time) (netbirdapi.SetupKey, error) {
	f.calls = append(f.calls, "create")
	if f.unknown == "create" {
		return netbirdapi.SetupKey{}, &netbirdapi.Error{Code: "provider_unavailable", OutcomeUnknown: true}
	}
	key := f.key
	key.Secret = fixtureSecret
	return key, nil
}
func (f *fakeProvider) FindOperation(context.Context, string) ([]netbirdapi.SetupKey, error) {
	f.calls = append(f.calls, "find-key")
	if len(f.calls) == 1 && !f.existing {
		return []netbirdapi.SetupKey{}, nil
	}
	key := f.key
	if !f.existing {
		key.UsedTimes = 1
	}
	return []netbirdapi.SetupKey{key}, nil
}
func (f *fakeProvider) InspectOwned(context.Context, string, string) (netbirdapi.SetupKey, error) {
	f.calls = append(f.calls, "inspect-key")
	key := f.key
	if f.inspectDrift {
		key.Expires = key.Expires.Add(time.Microsecond)
	}
	return key, nil
}
func (f *fakeProvider) DisableOwned(context.Context, string, string) (netbirdapi.SetupKey, error) {
	f.calls = append(f.calls, "disable")
	if f.unknown == "disable" {
		return netbirdapi.SetupKey{}, &netbirdapi.Error{Code: "provider_unavailable", OutcomeUnknown: true}
	}
	f.key.Revoked = true
	f.key.Valid = false
	f.key.UsedTimes = 1
	return f.key, nil
}
func (f *fakeProvider) FindOwnedPeer(context.Context, string, string, time.Time, time.Time) (netbirdapi.PeerOwnership, error) {
	f.calls = append(f.calls, "find-peer")
	p := f.proof
	if f.foreign {
		p.PeerID = "foreign-peer"
	}
	return p, nil
}
func (f *fakeProvider) RevokeVerifiedPeer(_ context.Context, p netbirdapi.PeerOwnership) error {
	f.calls = append(f.calls, "delete-peer")
	if !sameProof(p, f.proof) {
		return errors.New("untrusted fixture failure")
	}
	if f.unknown == "delete-peer" {
		return &netbirdapi.Error{Code: "provider_unavailable", OutcomeUnknown: true}
	}
	return nil
}
func (f *fakeProvider) RevokeOwned(context.Context, string, string) error {
	f.calls = append(f.calls, "delete-key")
	return nil
}
func (f *fakeProvider) Close() { f.closed = true }
func runFixture(t *testing.T, client provider, input string) (int, []reply, []byte) {
	t.Helper()
	var out bytes.Buffer
	clock := 0
	code := run(context.Background(), io.NopCloser(strings.NewReader(input)), &out, func(account, token string) (provider, error) {
		if account != fixtureOwner().AccountID || token != fixtureOwner().Token {
			t.Fatal("owner binding lost")
		}
		return client, nil
	}, func() time.Time { clock++; return fixtureNow.Add(time.Duration(clock) * time.Second) })
	return code, decodedReplies(t, out.Bytes()), out.Bytes()
}

func TestOwnerVerifierCreatesOnceAndCleansOnlyTheFreshOwnedPeerAndKey(t *testing.T) {
	client := fakeClient()
	code, replies, raw := runFixture(t, client, frames(fixtureOwner(), fixtureCommands()))
	if code != 0 || len(replies) != 6 || !replies[1].OK || replies[1].SetupKey != fixtureSecret || !replies[5].KeyDeleteAcknowledged || !client.closed {
		t.Fatal("closed complete flow failed")
	}
	for i, r := range replies {
		if i != 1 && (r.SetupKey != "" || r.SetupKeyID != "") {
			t.Fatal("setup material escaped successful prepare")
		}
	}
	if strings.Count(string(raw), fixtureSecret) != 1 || strings.Contains(string(raw), fixtureOwner().Token) {
		t.Fatal("credential output boundary failed")
	}
	want := []string{"find-key", "create", "find-key", "find-peer", "find-peer", "disable", "inspect-key", "find-peer", "delete-peer", "delete-key"}
	if strings.Join(client.calls, ",") != strings.Join(want, ",") {
		t.Fatal("unexpected or repeated provider action")
	}
}

func TestOwnerVerifierStopsForeignOwnershipAndLatchesUnknownMutations(t *testing.T) {
	for _, mode := range []string{"create", "disable", "delete-peer"} {
		client := fakeClient()
		client.unknown = mode
		commands := fixtureCommands()
		commands = append(commands, command{Action: "prepare"}, command{Action: "delete-peer"})
		code, replies, raw := runFixture(t, client, frames(fixtureOwner(), commands))
		if code == 0 || !client.closed || strings.Contains(string(raw), fixtureOwner().Token) {
			t.Fatal("unknown flow was accepted or leaked")
		}
		found := false
		for _, r := range replies {
			if r.OutcomeUnknown {
				found = true
			}
			if !r.OK && r.SetupKey != "" {
				t.Fatal("error exposed setup material")
			}
		}
		if !found {
			t.Fatal("unknown dispatch was hidden")
		}
		if strings.Count(strings.Join(client.calls, ","), mode) > 1 || slicesCount(client.calls, "delete-key") != 0 {
			t.Fatal("mutation repeated after unknown outcome")
		}
	}
	client := fakeClient()
	client.foreign = true
	_, _, raw := runFixture(t, client, frames(fixtureOwner(), fixtureCommands()))
	if slicesCount(client.calls, "disable") != 0 || slicesCount(client.calls, "delete-peer") != 0 || strings.Contains(string(raw), "foreign-peer") {
		t.Fatal("foreign peer reached mutation or output")
	}
	client = fakeClient()
	commands := fixtureCommands()[:2]
	commands = append(commands, command{Action: "reconcile", ExpectedPeerID: "another-peer"}, command{Action: "disable"})
	runFixture(t, client, frames(fixtureOwner(), commands))
	if slicesCount(client.calls, "disable") != 0 {
		t.Fatal("changed explicit peer retained mutation authority")
	}
}
func slicesCount(values []string, value string) int {
	n := 0
	for _, v := range values {
		if v == value {
			n++
		}
	}
	return n
}

func TestOwnerVerifierRejectsOpenFramesAndKeepsSecretsOutOfErrors(t *testing.T) {
	owner := fixtureOwner()
	valid := frames(owner, nil)
	for _, raw := range []string{"null\n", strings.Repeat("x", maxFrame+1) + "\n", strings.Replace(valid, `"schemaVersion":1`, `"schemaVersion":1,"schemaVersion":1`, 1), strings.Replace(valid, `"groups":`, `"unknown":true,"groups":`, 1)} {
		calls := 0
		var out bytes.Buffer
		code := run(context.Background(), io.NopCloser(strings.NewReader(raw)), &out, func(string, string) (provider, error) { calls++; return fakeClient(), nil }, time.Now)
		if code == 0 || calls != 0 || strings.Contains(out.String(), owner.Token) {
			t.Fatal("invalid private owner frame was used")
		}
	}
	for _, raw := range []string{`{"action":"prepare","expectedPeerId":null}`, `{"action":"prepare","expectedPeerId":""}`, `{"action":"reconcile","expectedPeerId":null}`, `{"action":"disable","arbitrary":true}`, `{"action":"prepare","action":"disable"}`} {
		client := fakeClient()
		code, _, _ := runFixture(t, client, valid+raw+"\n")
		if code == 0 || len(client.calls) != 0 {
			t.Fatal("open or ambiguous action reached the provider")
		}
	}
	client := fakeClient()
	commands := make([]command, maxCommands)
	for i := range commands {
		commands[i] = command{Action: "prepare"}
	}
	code, replies, _ := runFixture(t, client, frames(owner, commands))
	if code == 0 || replies[len(replies)-1].Code != "command_limit" || slicesCount(client.calls, "create") != 1 || slicesCount(client.calls, "delete-key") != 0 {
		t.Fatal("finite command budget or single creation changed")
	}
	var out bytes.Buffer
	code = run(context.Background(), io.NopCloser(strings.NewReader(valid)), &out, func(string, string) (provider, error) { return nil, errors.New(owner.Token + fixtureSecret) }, time.Now)
	if code == 0 || strings.Contains(out.String(), owner.Token) || strings.Contains(out.String(), fixtureSecret) {
		t.Fatal("underlying error escaped the closed code")
	}
}

func TestOwnerVerifierRequiresActualPipeHandles(t *testing.T) {
	t.Setenv("GITHUB_ACTIONS", "true")
	client, hosted := cloudProvider(fixtureOwner().AccountID, fixtureOwner().Token)
	if client != nil || !errors.Is(hosted, errHostedRuntime) {
		t.Fatal("hosted process could construct a Cloud client")
	}
	file, err := os.CreateTemp(t.TempDir(), "public-fixture-")
	if err != nil {
		t.Fatal("fixture file unavailable")
	}
	defer file.Close()
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal("fixture pipe unavailable")
	}
	defer read.Close()
	defer write.Close()
	if privatePipe(file) || !privatePipe(read) || !privatePipe(write) {
		t.Fatal("private handle classification changed")
	}
}

type closeObserved struct {
	*io.PipeReader
	closed chan struct{}
	once   sync.Once
}

func (p *closeObserved) Close() error {
	p.once.Do(func() { close(p.closed) })
	return p.PipeReader.Close()
}
func TestOwnerVerifierCancellationAndOutputLossNeverStartCleanup(t *testing.T) {
	read, write := io.Pipe()
	defer write.Close()
	owned := &closeObserved{PipeReader: read, closed: make(chan struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan int, 1)
	go func() {
		done <- run(ctx, owned, io.Discard, func(string, string) (provider, error) {
			t.Error("cancelled input constructed a client")
			return fakeClient(), nil
		}, time.Now)
	}()
	cancel()
	select {
	case <-owned.closed:
	case <-time.After(time.Second):
		t.Fatal("owned read was not cancelled")
	}
	select {
	case code := <-done:
		if code == 0 {
			t.Fatal("incomplete session accepted")
		}
	case <-time.After(time.Second):
		t.Fatal("reader helper survived cancellation")
	}
	client := fakeClient()
	owner := fixtureOwner()
	writer := &failPrepareWriter{}
	code := run(context.Background(), io.NopCloser(strings.NewReader(frames(owner, fixtureCommands()))), writer, func(string, string) (provider, error) { return client, nil }, time.Now)
	if code == 0 || slicesCount(client.calls, "create") != 1 || slicesCount(client.calls, "delete-key") != 0 || !client.closed {
		t.Fatal("lost private reply started a cleanup mutation")
	}
}

type failPrepareWriter struct{ writes int }

func (w *failPrepareWriter) Write(raw []byte) (int, error) {
	w.writes++
	if w.writes == 2 {
		return 0, io.ErrClosedPipe
	}
	return len(raw), nil
}

func TestOwnerVerifierActualAdapterUsesBoundAccountTLSAndOwnership(t *testing.T) {
	var mutex sync.Mutex
	owner := fixtureOwner()
	revoked, deletedPeer, deletedKey := false, false, false
	created := false
	creates := 0
	name := "syn443-" + owner.OperationTag
	key := func(secret bool) map[string]any {
		value := map[string]any{"id": "fixture-key", "name": name, "type": "one-off", "expires": fixtureNow.Add(24 * time.Hour), "valid": !revoked, "revoked": revoked, "used_times": 1, "usage_limit": 1, "auto_groups": owner.Groups, "ephemeral": false, "allow_extra_dns_labels": false}
		if secret {
			value["key"] = fixtureSecret
			value["used_times"] = 0
		}
		return value
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mutex.Lock()
		defer mutex.Unlock()
		if r.Header.Get("Authorization") != "Token "+owner.Token {
			t.Error("fixture authorization lost")
			w.WriteHeader(403)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.Method + " " + r.URL.Path {
		case "GET /api/accounts":
			json.NewEncoder(w).Encode([]map[string]string{{"id": owner.AccountID}})
		case "GET /api/setup-keys":
			if !created {
				io.WriteString(w, "[]")
			} else {
				json.NewEncoder(w).Encode([]any{key(false)})
			}
		case "POST /api/setup-keys":
			creates++
			created = true
			w.WriteHeader(201)
			json.NewEncoder(w).Encode(key(true))
		case "GET /api/setup-keys/fixture-key":
			if deletedKey {
				w.WriteHeader(404)
			} else {
				json.NewEncoder(w).Encode(key(false))
			}
		case "PUT /api/setup-keys/fixture-key":
			revoked = true
			json.NewEncoder(w).Encode(key(false))
		case "GET /api/events/audit":
			json.NewEncoder(w).Encode([]map[string]any{{"id": "fixture-event", "timestamp": fixtureNow.Add(time.Second), "activity_code": "peer.setupkey.add", "initiator_id": "fixture-key", "target_id": "fixture-peer", "meta": map[string]string{"setup_key_name": name}}})
		case "GET /api/peers/fixture-peer":
			if deletedPeer {
				w.WriteHeader(404)
			} else {
				json.NewEncoder(w).Encode(map[string]any{"id": "fixture-peer", "created_at": fixtureNow})
			}
		case "DELETE /api/peers/fixture-peer":
			deletedPeer = true
			w.WriteHeader(204)
		case "DELETE /api/setup-keys/fixture-key":
			deletedKey = true
			w.WriteHeader(204)
		default:
			t.Error("fixture saw an unaddressed path")
			w.WriteHeader(404)
		}
	}))
	defer server.Close()
	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())
	var out bytes.Buffer
	clock := 0
	code := run(context.Background(), io.NopCloser(strings.NewReader(frames(owner, fixtureCommands()))), &out, func(account, token string) (provider, error) {
		return netbirdapi.New(netbirdapi.Config{ResourceID: resourceID, AccountID: account, Token: token, APIOrigin: server.URL, Roots: pool, AllowedNetworks: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}, FixtureLoopback: true})
	}, func() time.Time { clock++; return fixtureNow.Add(time.Duration(clock) * time.Second) })
	mutex.Lock()
	defer mutex.Unlock()
	if code != 0 || creates != 1 || !revoked || !deletedPeer || !deletedKey || strings.Count(out.String(), fixtureSecret) != 1 || strings.Contains(out.String(), owner.Token) {
		stage, code := "other", "other"
		values := decodedReplies(t, out.Bytes())
		if len(values) > 0 {
			last := values[len(values)-1]
			switch last.Stage {
			case "ready", "input", "prepare", "reconcile", "disable", "delete-peer", "delete-key":
				stage = last.Stage
			}
			closed := closedFailure("input", &netbirdapi.Error{Code: last.Code})
			if closed.Code != "adapter_failure" {
				code = closed.Code
			} else {
				switch last.Code {
				case "created", "owned", "disabled", "peer_delete_acknowledged", "key_delete_acknowledged", "invalid_created_key", "key_reconciliation_failed", "usage_not_confirmed", "invalid_disabled_key", "key_changed":
					code = last.Code
				}
			}
		}
		t.Fatalf("actual adapter lifecycle failed stage=%s code=%s", stage, code)
	}
}

func fixtureResumeOwner() ownerInput {
	owner := fixtureOwner()
	owner.Mode = "resume_fixture"
	owner.SetupKeyID = "fixture-key"
	owner.ExpectedPeerID = "fixture-peer"
	owner.DispatchAtMs = fixtureNow.UnixMilli()
	return owner
}
func existingFixture() *fakeProvider {
	client := fakeClient()
	client.existing = true
	client.key.UsedTimes = 1
	return client
}

func TestOwnerVerifierResumesOnlyTheIssuedFixtureWithoutCreatingOrReturningASecret(t *testing.T) {
	client := existingFixture()
	code, replies, raw := runFixture(t, client, frames(fixtureResumeOwner(), fixtureCommands()))
	if code != 0 || len(replies) != 6 || replies[0].Code != "fixture_reconciled" || !replies[0].PeerOwned || replies[1].Code != "fixture_prepare_forbidden" || !replies[5].KeyDeleteAcknowledged {
		t.Fatal("bounded fixture resume failed")
	}
	if slicesCount(client.calls, "create") != 0 || slicesCount(client.calls, "disable") != 1 || slicesCount(client.calls, "delete-peer") != 1 || slicesCount(client.calls, "delete-key") != 1 {
		t.Fatal("resume created or repeated a mutation")
	}
	for _, r := range replies {
		if r.SetupKey != "" || r.SetupKeyID != "" {
			t.Fatal("resume returned setup material")
		}
	}
	if strings.Contains(string(raw), fixtureSecret) || strings.Contains(string(raw), fixtureOwner().Token) {
		t.Fatal("resume exposed a credential")
	}
	client = existingFixture()
	client.unknown = "disable"
	code, replies, _ = runFixture(t, client, frames(fixtureResumeOwner(), []command{{Action: "disable"}, {Action: "delete-peer"}, {Action: "delete-key"}}))
	if code == 0 || !replies[1].OutcomeUnknown || slicesCount(client.calls, "create") != 0 || slicesCount(client.calls, "disable") != 1 || slicesCount(client.calls, "delete-peer") != 0 || slicesCount(client.calls, "delete-key") != 0 {
		t.Fatal("resume ignored an uncertain mutation")
	}
}

func TestOwnerVerifierRejectsOpenStaleForeignAndDivergentFixtureRecovery(t *testing.T) {
	for _, change := range []func(*ownerInput, *fakeProvider){
		func(o *ownerInput, _ *fakeProvider) { o.Mode = "" },
		func(o *ownerInput, _ *fakeProvider) { o.Mode = "arbitrary" },
		func(o *ownerInput, _ *fakeProvider) { o.SetupKeyID = "another-key" },
		func(o *ownerInput, _ *fakeProvider) { o.ExpectedPeerID = "another-peer" },
		func(o *ownerInput, _ *fakeProvider) { o.Groups = []string{"another-group"} },
		func(o *ownerInput, _ *fakeProvider) { o.DispatchAtMs = 0 },
		func(o *ownerInput, _ *fakeProvider) { o.DispatchAtMs = fixtureNow.Add(2 * time.Hour).UnixMilli() },
		func(o *ownerInput, _ *fakeProvider) {
			o.DispatchAtMs = fixtureNow.Add(-2 * fixtureResumeLifetime).UnixMilli()
		},
		func(_ *ownerInput, f *fakeProvider) { f.key.Type = "reusable" },
		func(_ *ownerInput, f *fakeProvider) { f.key.UsageLimit = 2 },
		func(_ *ownerInput, f *fakeProvider) { f.key.UsedTimes = 0 },
		func(_ *ownerInput, f *fakeProvider) { f.key.UsedTimes = 2 },
		func(_ *ownerInput, f *fakeProvider) { f.key.Expires = fixtureNow.Add(22 * time.Hour) },
		func(_ *ownerInput, f *fakeProvider) { f.key.Expires = fixtureNow.Add(26 * time.Hour) },
		func(_ *ownerInput, f *fakeProvider) { f.inspectDrift = true },
		func(_ *ownerInput, f *fakeProvider) { f.foreign = true },
		func(_ *ownerInput, f *fakeProvider) { f.proof.AccountID = "another-account" },
	} {
		owner, client := fixtureResumeOwner(), existingFixture()
		change(&owner, client)
		code, _, _ := runFixture(t, client, frames(owner, []command{{Action: "disable"}, {Action: "delete-peer"}, {Action: "delete-key"}}))
		if code == 0 || slicesCount(client.calls, "create") != 0 || slicesCount(client.calls, "disable") != 0 || slicesCount(client.calls, "delete-peer") != 0 || slicesCount(client.calls, "delete-key") != 0 {
			t.Fatal("foreign, stale or inconsistent recovery obtained mutation authority")
		}
	}
	client := existingFixture()
	current := fixtureNow.Add(time.Minute)
	state := session{client: client, owner: fixtureResumeOwner(), now: func() time.Time { return current }}
	if result := state.resumeFixture(context.Background()); !result.OK {
		t.Fatal("synthetic recovery precondition failed")
	}
	current = fixtureNow.Add(fixtureResumeLifetime)
	if result := state.step(context.Background(), command{Action: "disable"}); result.Code != "fixture_resume_expired" || slicesCount(client.calls, "disable") != 0 {
		t.Fatal("recovery cutoff extended after admission")
	}
}
