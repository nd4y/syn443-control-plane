package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
)

func overlayReviewFixture(now time.Time) overlayReviewInput {
	resource := enrollment.BrokerPolicyResource{
		ResourceID: "synthetic-private-resource", Revision: 7, AccountID: "synthetic-private-account",
		ManagementOrigin: "https://overlay.example.invalid", NetworkID: "synthetic-private-network",
		Groups: []string{"synthetic-private-group"},
	}
	grant := fingerprintGrant(now, "synthetic-private-subject")
	grant.OverlayGroups = map[string][]string{resource.ResourceID: resource.Groups}
	return overlayReviewInput{
		ServiceID: "synthetic-private-service", Resources: []enrollment.BrokerPolicyResource{resource},
		Grants: []enrollment.Grant{grant},
	}
}

func overlayReviewJSON(t *testing.T, request overlayReviewInput) []byte {
	t.Helper()
	raw, err := json.Marshal(request)
	if err != nil {
		t.Fatal("cannot encode synthetic review")
	}
	return raw
}

func TestOverlayReviewCommand(t *testing.T) {
	now := time.Unix(1800000000, 0)
	clock := func() time.Time { return now }
	request := overlayReviewFixture(now)
	raw := overlayReviewJSON(t, request)
	reject := func(t *testing.T, input []byte) {
		t.Helper()
		var sink fingerprintWriter
		if fingerprintOverlayReview(bytes.NewReader(input), &sink, clock) != identity.ErrInvalid || sink.calls != 0 || sink.Len() != 0 {
			t.Fatal("invalid review must fail without any stdout write")
		}
	}

	t.Run("metadata-only", func(t *testing.T) {
		expected, err := enrollment.FingerprintOverlayReview(request.ServiceID, request.Resources, request.Grants, now)
		if err != nil {
			t.Fatal("valid synthetic review refused by enrollment")
		}
		var sink fingerprintWriter
		if fingerprintOverlayReview(bytes.NewReader(raw), &sink, clock) != nil || sink.calls != 1 ||
			sink.Len() > 49152+1 || bytes.Count(sink.Bytes(), []byte{'\n'}) != 1 || !bytes.Equal(sink.Bytes(), append(expected, '\n')) {
			t.Fatal("expected one bounded native review with exactly one final LF")
		}
		var result struct {
			Version     int `json:"version"`
			Assignments []struct {
				Binding    string `json:"binding"`
				Dependency string `json:"dependency"`
			} `json:"assignments"`
		}
		if identity.DecodeOperatorDocument(sink.Bytes(), &result) != nil || result.Version != 1 || len(result.Assignments) != 1 {
			t.Fatal("unexpected fields or count in review")
		}
		row := result.Assignments[0]
		for _, value := range []string{row.Binding, row.Dependency} {
			decoded, err := base64.RawURLEncoding.Strict().DecodeString(value)
			if err != nil || len(value) != 43 || len(decoded) != 32 {
				t.Fatal("invalid review fingerprint encoding")
			}
		}
		g, r := request.Grants[0], request.Resources[0]
		review, err := enrollment.ParseOverlayReview(sink.Bytes())
		if err != nil {
			t.Fatal("the configuration worker cannot load the operator output")
		}
		target := enrollment.ConfigurationTarget{Device: "reviewed-device", Owner: enrollment.Owner(g.Issuer, g.Subject), GrantHash: g.Hash()}
		dep, err := review.Check(target, r.ResourceID, r.NetworkID, r.ManagementOrigin)
		if err != nil || dep != row.Dependency {
			t.Fatal("operator output did not authorize the exact binding")
		}
		target.Owner = enrollment.Owner(g.Issuer, "other-test-user")
		if _, err := review.Check(target, r.ResourceID, r.NetworkID, r.ManagementOrigin); err != enrollment.ErrDenied {
			t.Fatal("a different owner reused the binding")
		}
		for _, field := range []string{request.ServiceID, r.ResourceID, r.NetworkID, r.AccountID, r.ManagementOrigin,
			r.Groups[0], g.Issuer, g.Subject, g.Template.EngineConfigB64, g.Template.ContentHash,
			enrollment.Owner(g.Issuer, g.Subject), g.Hash()} {
			if bytes.Contains(sink.Bytes(), []byte(field)) {
				t.Fatal("private source field or unscoped identity reached stdout")
			}
		}
	})

	t.Run("strict-document", func(t *testing.T) {
		for _, input := range [][]byte{
			nil, []byte("null"), []byte("{}"), []byte("[]"), append(bytes.Clone(raw), 0xff),
			append(bytes.Clone(raw), raw...),
			bytes.Replace(raw, []byte(`"serviceId":`), []byte(`"serviceId":"other","serviceId":`), 1),
			bytes.Replace(raw, []byte(`"serviceId":`), []byte(`"serviceID":`), 1),
			bytes.Replace(raw, []byte(`"resources":`), []byte(`"extra":0,"resources":`), 1),
			bytes.Replace(raw, []byte(`"resourceId":`), []byte(`"token":"synthetic-private","resourceId":`), 1),
			bytes.Replace(raw, []byte(`"subject":`), []byte(`"subject":"other","subject":`), 1),
			bytes.Replace(raw, []byte(`"deviceLimit":`), []byte(`"DeviceLimit":`), 1),
		} {
			reject(t, input)
		}
	})

	t.Run("invalid-assignment", func(t *testing.T) {
		bad := overlayReviewFixture(now)
		bad.Grants[0].OverlayGroups = nil
		reject(t, overlayReviewJSON(t, bad))
		bad = overlayReviewFixture(now)
		other := fingerprintGrant(now, "synthetic-private-second")
		other.OverlayGroups = map[string][]string{bad.Resources[0].ResourceID: {"unassigned-group"}}
		bad.Grants = append(bad.Grants, other)
		reject(t, overlayReviewJSON(t, bad))
		bad = overlayReviewFixture(now)
		bad.Resources = append(bad.Resources, bad.Resources[0])
		reject(t, overlayReviewJSON(t, bad))
	})

	t.Run("bounded-stdin", func(t *testing.T) {
		exact := append(bytes.Clone(raw), bytes.Repeat([]byte{' '}, 524288-len(raw))...)
		var sink fingerprintWriter
		if fingerprintOverlayReview(bytes.NewReader(exact), &sink, clock) != nil || sink.calls != 1 {
			t.Fatal("valid exact 512 KiB input rejected")
		}
		oversized := &fingerprintReadCounter{reader: bytes.NewReader(append(exact, bytes.Repeat([]byte{' '}, 4096)...))}
		var refused fingerprintWriter
		if fingerprintOverlayReview(oversized, &refused, clock) != identity.ErrInvalid || refused.calls != 0 || oversized.read != 524289 {
			t.Fatal("oversized input was not stopped at the single lookahead byte")
		}
	})

	t.Run("clock-after-eof", func(t *testing.T) {
		reader := &fingerprintReadCounter{reader: bytes.NewReader(raw)}
		var sink fingerprintWriter
		calls := 0
		err := fingerprintOverlayReview(reader, &sink, func() time.Time {
			calls++
			if !reader.eof {
				t.Fatal("clock read before full input")
			}
			return now.Add(2 * time.Hour)
		})
		if err != identity.ErrInvalid || calls != 1 || sink.calls != 0 {
			t.Fatal("grant expired while reading stdin must not be used")
		}
	})

	t.Run("io-failures", func(t *testing.T) {
		var sink fingerprintWriter
		if fingerprintOverlayReview(nil, &sink, clock) != identity.ErrInvalid ||
			fingerprintOverlayReview(bytes.NewReader(raw), nil, clock) != identity.ErrInvalid ||
			fingerprintOverlayReview(bytes.NewReader(raw), &sink, nil) != identity.ErrInvalid ||
			fingerprintOverlayReview(io.MultiReader(bytes.NewReader(raw), fingerprintReaderError{}), &sink, clock) != identity.ErrInvalid ||
			sink.calls != 0 {
			t.Fatal("missing dependencies or failed stdin must not emit a review")
		}
		for _, out := range []*fingerprintWriter{{short: true}, {err: errors.New("synthetic-private-write-error")}} {
			if fingerprintOverlayReview(bytes.NewReader(raw), out, clock) != identity.ErrInvalid || out.calls != 1 {
				t.Fatal("stdout failure must return a generic error without retrying")
			}
		}
	})

	t.Run("early-dispatch", func(t *testing.T) {
		// Use the real process entry point. No other test may run in parallel.
		args, stdin, stdout := os.Args, os.Stdin, os.Stdout
		t.Cleanup(func() { os.Args, os.Stdin, os.Stdout = args, stdin, stdout })
		dir := t.TempDir()
		for _, key := range []string{"SYN443_ENROLLMENT_CONFIG", "SYN443_ENROLLMENT_GRANTS", "SYN443_OVERLAY_POLICY_RESOURCES"} {
			t.Setenv(key, filepath.Join(dir, "must-not-read.json"))
		}
		input, err := os.CreateTemp(dir, "stdin-*")
		if err != nil {
			t.Fatal(err)
		}
		defer input.Close()
		output, err := os.CreateTemp(dir, "stdout-*")
		if err != nil {
			t.Fatal(err)
		}
		defer output.Close()
		// The dispatcher uses the live clock. A fixed permanent candidate
		// keeps its input and fingerprints deterministic across runs.
		document := overlayReviewFixture(now)
		document.Grants[0].DeviceLimit = 1
		document.Grants[0].Until = enrollment.PermanentDeviceUntil
		expected, err := enrollment.FingerprintOverlayReview(document.ServiceID, document.Resources, document.Grants, now)
		if err != nil {
			t.Fatal("permanent synthetic review refused")
		}
		if _, err := input.Write(overlayReviewJSON(t, document)); err != nil {
			t.Fatal(err)
		}
		if _, err := input.Seek(0, io.SeekStart); err != nil {
			t.Fatal(err)
		}
		os.Stdin, os.Stdout = input, output
		os.Args = []string{"enrollment-admin", "fingerprint-overlay-review", "--config"}
		if run() != identity.ErrInvalid {
			t.Fatal("unexpected flags accepted")
		}
		if pos, err := input.Seek(0, io.SeekCurrent); err != nil || pos != 0 {
			t.Fatal("invalid arguments consumed stdin")
		}
		if stat, err := output.Stat(); err != nil || stat.Size() != 0 {
			t.Fatal("invalid arguments emitted metadata")
		}
		os.Args = os.Args[:2]
		if run() != nil {
			t.Fatal("offline review failed with unavailable configuration")
		}
		if _, err := output.Seek(0, io.SeekStart); err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(io.LimitReader(output, 49152+2))
		if err != nil || !bytes.Equal(got, append(expected, '\n')) {
			t.Fatal("actual command output differs from native review")
		}
	})
}
