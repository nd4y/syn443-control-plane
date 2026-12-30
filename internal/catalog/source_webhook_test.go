package catalog

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

const callbackTestAudience = "Test-env_1000001"
const callbackTestSignature = "X-SYN443-Signature"
const callbackTestType = "syn443.source.refresh.v1"

func callbackTestClock() time.Time { return time.Unix(1800000000, 0) }

func callbackTestKey(t *testing.T, id string) (sourceWebhookBinding, ed25519.PrivateKey) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return sourceWebhookBinding{SourceID: id, Owner: "owner", Revision: 1, MinIntervalSeconds: 60, PublicKey: base64.RawURLEncoding.EncodeToString(public)}, private
}

// Build the wire documents independently of the handler's Go field tags.
func callbackTestConfig(audience string, bindings ...sourceWebhookBinding) string {
	var entries []string
	for _, b := range bindings {
		entries = append(entries, fmt.Sprintf(`{"sourceId":%q,"owner":%q,"revision":%d,"minIntervalSeconds":%d,"publicKey":%q}`,
			b.SourceID, b.Owner, b.Revision, b.MinIntervalSeconds, b.PublicKey))
	}
	return fmt.Sprintf(`{"version":1,"audience":%q,"sources":[%s]}`, audience, strings.Join(entries, ","))
}

func callbackTestEvent(b sourceWebhookBinding) sourceWebhookEvent {
	nonce := make([]byte, 16)
	nonce[15] = 1
	return sourceWebhookEvent{Type: callbackTestType, Audience: callbackTestAudience, SourceID: b.SourceID, Revision: b.Revision,
		Nonce: base64.RawURLEncoding.EncodeToString(nonce), IssuedAt: callbackTestClock().Unix()}
}

func callbackTestBody(e sourceWebhookEvent) string {
	return fmt.Sprintf(`{"nonce":%q, "revision":%d, "issuedAt":%d, "sourceId":%q, "audience":%q, "type":%q}`,
		e.Nonce, e.Revision, e.IssuedAt, e.SourceID, e.Audience, e.Type)
}

func callbackTestRequest(key ed25519.PrivateKey, raw string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "https://example.invalid/v1/source-events", strings.NewReader(raw))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set(callbackTestSignature, base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, []byte(raw))))
	return r
}

// All three raw encodings here have unused bits in the final character.
func callbackTestNoncanonical(s string) string {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	last := len(s) - 1
	return s[:last] + string(alphabet[strings.IndexByte(alphabet, s[last])^1])
}

type callbackTestQueue struct {
	calls   int
	binding sourceWebhookBinding
	event   sourceWebhookEvent
	body    []byte
	err     error
}

func (q *callbackTestQueue) submit(_ context.Context, b sourceWebhookBinding, e sourceWebhookEvent, raw []byte) error {
	q.calls++
	q.binding, q.event, q.body = b, e, bytes.Clone(raw)
	return q.err
}

func (q *callbackTestQueue) handler(t *testing.T, config string) http.Handler {
	t.Helper()
	h, err := newSourceWebhook([]byte(config), callbackTestClock, q.submit)
	if err != nil || h == nil {
		t.Fatal("valid callback configuration rejected")
	}
	return h
}

func (q *callbackTestQueue) check(t *testing.T, h http.Handler, r *http.Request, status, calls int) {
	t.Helper()
	before := q.calls
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	response := w.Result()
	defer response.Body.Close()
	cache := response.Header.Values("Cache-Control")
	if response.StatusCode != status || w.Body.Len() != 0 || len(cache) != 1 || cache[0] != "no-store" || q.calls-before != calls {
		t.Fatalf("got status %d, %d response bytes and %d queue calls, want %d with empty no-store response and %d calls", response.StatusCode, w.Body.Len(), q.calls-before, status, calls)
	}
}

func TestSourceWebhookConfigBoundsAndClosedShape(t *testing.T) {
	b, _ := callbackTestKey(t, "demo")
	var q callbackTestQueue
	config := callbackTestConfig(callbackTestAudience, b)
	q.handler(t, config)
	q.handler(t, config+strings.Repeat(" ", 65536-len(config)))
	maximum := b
	maximum.SourceID, maximum.Owner = strings.Repeat("s", 48), strings.Repeat("o", 128)
	maximum.Revision, maximum.MinIntervalSeconds = 9007199254740991, 86400
	q.handler(t, callbackTestConfig(strings.Repeat("A", 64), maximum))
	many := make([]sourceWebhookBinding, 129)
	for i := range many {
		many[i] = b
		many[i].SourceID = fmt.Sprintf("fixture-%d", i)
	}
	q.handler(t, callbackTestConfig(callbackTestAudience, many[:128]...))
	if _, err := newSourceWebhook([]byte(config), nil, q.submit); err == nil {
		t.Fatal("missing clock accepted")
	}
	if _, err := newSourceWebhook([]byte(config), callbackTestClock, nil); err == nil {
		t.Fatal("missing queue accepted")
	}
	reject := func(name, raw string) {
		t.Helper()
		if _, err := newSourceWebhook([]byte(raw), callbackTestClock, q.submit); err == nil {
			t.Errorf("accepted invalid callback configuration: %s", name)
		}
	}
	reject("empty", "")
	reject("trailing JSON", config+"{}")
	reject("oversize", config+strings.Repeat(" ", 65537-len(config)))
	reject("no bindings", callbackTestConfig(callbackTestAudience))
	reject("too many bindings", callbackTestConfig(callbackTestAudience, many...))
	duplicate := b
	duplicate.Owner, duplicate.Revision = "other", 2
	reject("duplicate source ID", callbackTestConfig(callbackTestAudience, b, duplicate))
	for _, audience := range []string{"", strings.Repeat("a", 15), strings.Repeat("a", 65), "other.deployment.tag"} {
		reject("audience", callbackTestConfig(audience, b))
	}
	for name, change := range map[string][2]string{
		"wrong version":      {`"version":1`, `"version":2`},
		"missing version":    {`"version":1,`, ""},
		"unknown top field":  {`"version":1`, `"version":1,"debug":true`},
		"duplicate field":    {`"version":1`, `"version":1,"version":1`},
		"top field case":     {`"version"`, `"Version"`},
		"binding field case": {`"sourceId"`, `"sourceID"`},
		"duplicate owner":    {`"owner":"owner"`, `"owner":"owner","owner":"owner"`},
		"unknown binding":    {`"revision":1`, `"revision":1,"publish":true`},
		"missing interval":   {`"minIntervalSeconds":60,`, ""},
	} {
		reject(name, strings.Replace(config, change[0], change[1], 1))
	}
	for name, change := range map[string]func(*sourceWebhookBinding){
		"empty ID":       func(v *sourceWebhookBinding) { v.SourceID = "" },
		"invalid ID":     func(v *sourceWebhookBinding) { v.SourceID = "a/b" },
		"long ID":        func(v *sourceWebhookBinding) { v.SourceID = strings.Repeat("s", 49) },
		"empty owner":    func(v *sourceWebhookBinding) { v.Owner = "" },
		"invalid owner":  func(v *sourceWebhookBinding) { v.Owner = "a b" },
		"long owner":     func(v *sourceWebhookBinding) { v.Owner = strings.Repeat("o", 129) },
		"zero revision":  func(v *sourceWebhookBinding) { v.Revision = 0 },
		"large revision": func(v *sourceWebhookBinding) { v.Revision = 9007199254740992 },
		"short interval": func(v *sourceWebhookBinding) { v.MinIntervalSeconds = 59 },
		"long interval":  func(v *sourceWebhookBinding) { v.MinIntervalSeconds = 86401 },
	} {
		bad := b
		change(&bad)
		reject(name, callbackTestConfig(callbackTestAudience, bad))
	}
	for _, key := range []string{"", "!", b.PublicKey + "=", callbackTestNoncanonical(b.PublicKey), b.PublicKey + "\n",
		base64.RawURLEncoding.EncodeToString(make([]byte, 32)),
		base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 31)),
		base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 33))} {
		bad := b
		bad.PublicKey = key
		reject("public key", callbackTestConfig(callbackTestAudience, bad))
	}
	if q.calls != 0 {
		t.Fatal("configuration submitted an event")
	}
}

func TestSourceWebhookAcceptsExactBytesAndTimeBounds(t *testing.T) {
	first, firstKey := callbackTestKey(t, "demo")
	second, secondKey := callbackTestKey(t, "other")
	second.Owner, second.Revision, second.MinIntervalSeconds = "other-owner", 19, 86400
	var q callbackTestQueue
	h := q.handler(t, callbackTestConfig(callbackTestAudience, first, second))
	for _, tc := range []struct {
		binding sourceWebhookBinding
		key     ed25519.PrivateKey
		age     int64
	}{{first, firstKey, 0}, {second, secondKey, 90}} {
		event := callbackTestEvent(tc.binding)
		event.IssuedAt -= tc.age
		raw := callbackTestBody(event)
		if tc.age == 90 {
			raw += strings.Repeat(" ", 1024-len(raw))
		}
		q.check(t, h, callbackTestRequest(tc.key, raw), http.StatusAccepted, 1)
		if q.binding != tc.binding || q.event != event || !bytes.Equal(q.body, []byte(raw)) {
			t.Fatal("queue did not receive the exact configured binding, verified event and signed bytes")
		}
	}
}

func TestSourceWebhookRejectsInvalidTransportAndSignature(t *testing.T) {
	b, key := callbackTestKey(t, "demo")
	other, otherKey := callbackTestKey(t, "other")
	raw := callbackTestBody(callbackTestEvent(b))
	var q callbackTestQueue
	h := q.handler(t, callbackTestConfig(callbackTestAudience, b, other))
	for name, mutate := range map[string]func(*http.Request){
		"wrong method":        func(r *http.Request) { r.Method = http.MethodGet },
		"no TLS":              func(r *http.Request) { r.TLS = nil },
		"wrong path":          func(r *http.Request) { r.URL.Path += "/" },
		"escaped path":        func(r *http.Request) { r.URL.RawPath = "/v1/%73ource-events" },
		"query":               func(r *http.Request) { r.URL.RawQuery = "a=1" },
		"empty query":         func(r *http.Request) { r.URL.ForceQuery = true },
		"fragment":            func(r *http.Request) { r.URL.Fragment = "part" },
		"user info":           func(r *http.Request) { r.URL.User = url.User("fixture") },
		"cookie":              func(r *http.Request) { r.Header.Set("Cookie", "sample=1") },
		"authorization":       func(r *http.Request) { r.Header.Set("Authorization", "unrelated") },
		"content encoding":    func(r *http.Request) { r.Header.Set("Content-Encoding", "identity") },
		"empty cookie":        func(r *http.Request) { r.Header.Set("Cookie", "") },
		"empty authorization": func(r *http.Request) { r.Header.Set("Authorization", "") },
		"empty encoding":      func(r *http.Request) { r.Header.Set("Content-Encoding", "") },
		"missing media type":  func(r *http.Request) { r.Header.Del("Content-Type") },
		"wrong media type":    func(r *http.Request) { r.Header.Set("Content-Type", "text/plain") },
		"media parameters":    func(r *http.Request) { r.Header.Set("Content-Type", "application/json; charset=utf-8") },
		"duplicate media":     func(r *http.Request) { r.Header.Add("Content-Type", "application/json") },
		"missing signature":   func(r *http.Request) { r.Header.Del(callbackTestSignature) },
		"duplicate signature": func(r *http.Request) { r.Header.Add(callbackTestSignature, r.Header.Get(callbackTestSignature)) },
		"invalid signature":   func(r *http.Request) { r.Header.Set(callbackTestSignature, "!") },
		"short signature":     func(r *http.Request) { r.Header.Set(callbackTestSignature, "AQ") },
		"padded signature":    func(r *http.Request) { r.Header.Set(callbackTestSignature, r.Header.Get(callbackTestSignature)+"==") },
		"noncanonical signature": func(r *http.Request) {
			r.Header.Set(callbackTestSignature, callbackTestNoncanonical(r.Header.Get(callbackTestSignature)))
		},
		"other bound key": func(r *http.Request) {
			r.Header.Set(callbackTestSignature, callbackTestRequest(otherKey, raw).Header.Get(callbackTestSignature))
		},
		"changed whitespace": func(r *http.Request) {
			r.Header.Set(callbackTestSignature, callbackTestRequest(key, raw+"\n").Header.Get(callbackTestSignature))
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := callbackTestRequest(key, raw)
			mutate(r)
			q.check(t, h, r, http.StatusNotFound, 0)
		})
	}
	long := raw + strings.Repeat(" ", 1025-len(raw))
	for _, size := range []int64{1025, -1} {
		r := callbackTestRequest(key, long)
		r.ContentLength = size
		q.check(t, h, r, http.StatusNotFound, 0)
	}
}

func TestSourceWebhookRejectsInvalidSignedEvents(t *testing.T) {
	b, key := callbackTestKey(t, "demo")
	var q callbackTestQueue
	h := q.handler(t, callbackTestConfig(callbackTestAudience, b))
	event := callbackTestEvent(b)
	raw := callbackTestBody(event)
	reject := func(t *testing.T, body string) {
		t.Helper()
		// Sign each invalid event independently, including malformed JSON.
		q.check(t, h, callbackTestRequest(key, body), http.StatusNotFound, 0)
	}
	for name, change := range map[string][2]string{
		"wrong type":         {callbackTestType, "syn443.source.publish.v1"},
		"wrong deployment":   {callbackTestAudience, "Test-env_1000002"},
		"unknown source":     {`"demo"`, `"other"`},
		"previous revision":  {`"revision":1`, `"revision":0`},
		"different revision": {`"revision":1`, `"revision":2`},
		"field case":         {`"sourceId"`, `"SourceId"`},
		"missing source":     {`"sourceId":"demo",`, ""},
		"missing nonce":      {fmt.Sprintf(`"nonce":%q,`, event.Nonce), ""},
		"missing issue time": {`"issuedAt":1800000000,`, ""},
		"duplicate field":    {`"revision":1`, `"revision":1,"revision":1`},
		"unknown field":      {`"revision":1`, `"revision":1,"publish":true`},
		"fractional time":    {"1800000000", "1800000000.5"},
		"string time":        {"1800000000", `"1800000000"`},
		"too old":            {"1800000000", "1799999909"},
		"future":             {"1800000000", "1800000001"},
	} {
		t.Run(name, func(t *testing.T) {
			reject(t, strings.Replace(raw, change[0], change[1], 1))
		})
	}
	for _, body := range []string{"", "null", "[]", "{", raw + "{}"} {
		reject(t, body)
	}
	for _, nonce := range []string{"", "!", event.Nonce + "==", callbackTestNoncanonical(event.Nonce), event.Nonce + "\n",
		base64.RawURLEncoding.EncodeToString(make([]byte, 16)),
		base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 15)),
		base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 17))} {
		bad := event
		bad.Nonce = nonce
		reject(t, callbackTestBody(bad))
	}
}

func TestSourceWebhookSubmitOutcomes(t *testing.T) {
	b, key := callbackTestKey(t, "demo")
	raw := callbackTestBody(callbackTestEvent(b))
	for _, tc := range []struct {
		err    error
		status int
	}{
		{nil, http.StatusAccepted},
		{ErrDenied, http.StatusNotFound},
		{ErrConflict, http.StatusConflict},
		{errWebhookLimited, http.StatusTooManyRequests},
		{errors.New("synthetic queue error"), http.StatusServiceUnavailable},
	} {
		q := callbackTestQueue{err: tc.err}
		h := q.handler(t, callbackTestConfig(callbackTestAudience, b))
		q.check(t, h, callbackTestRequest(key, raw), tc.status, 1)
	}
}
