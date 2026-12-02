// netbird-verify is a temporary owner-operated adapter test, not a service.
// Both handles must be private parent pipes. Never run it in a terminal or
// redirect its successful prepare reply to a file: that one reply has a key.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"sync"
	"time"

	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/netbirdapi"
)

const (
	cloudOrigin     = "https://api.netbird.io"
	resourceID      = "oneoff-owner-verifier"
	maxFrame        = 16384
	maxCommands     = 8
	sessionLifetime = 5 * time.Minute
)

var errHostedRuntime = errors.New("hosted_execution_refused")

func cloudProvider(account, token string) (provider, error) {
	if os.Getenv("GITHUB_ACTIONS") != "" {
		return nil, errHostedRuntime
	}
	return netbirdapi.New(netbirdapi.Config{ResourceID: resourceID, AccountID: account, Token: token, APIOrigin: cloudOrigin})
}

type ownerInput struct {
	SchemaVersion  int      `json:"schemaVersion"`
	AccountID      string   `json:"accountId"`
	Token          string   `json:"token"`
	OperationTag   string   `json:"operationTag"`
	Groups         []string `json:"groups"`
	Mode           string   `json:"mode,omitempty"`
	SetupKeyID     string   `json:"setupKeyId,omitempty"`
	ExpectedPeerID string   `json:"expectedPeerId,omitempty"`
	DispatchAtMs   int64    `json:"dispatchAtMs,omitempty"`
}

func (value *ownerInput) UnmarshalJSON(raw []byte) error {
	type plain ownerInput
	var decoded plain
	if identity.Decode(raw, &decoded, true) != nil {
		return io.ErrUnexpectedEOF
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || fields == nil {
		return io.ErrUnexpectedEOF
	}
	keys := []string{"schemaVersion", "accountId", "token", "operationTag", "groups"}
	if decoded.Mode == "resume_fixture" {
		keys = append(keys, "mode", "setupKeyId", "expectedPeerId", "dispatchAtMs")
	} else if decoded.Mode != "" {
		return io.ErrUnexpectedEOF
	}
	if len(fields) != len(keys) {
		return io.ErrUnexpectedEOF
	}
	for _, key := range keys {
		if raw, ok := fields[key]; !ok || string(raw) == "null" {
			return io.ErrUnexpectedEOF
		}
	}
	*value = ownerInput(decoded)
	return nil
}

type command struct {
	Action          string `json:"action"`
	ExpectedPeerID  string `json:"expectedPeerId,omitempty"`
	expectedPresent bool
}

func (ownerInput) String() string   { return "OwnerVerifierInput([redacted])" }
func (ownerInput) GoString() string { return "OwnerVerifierInput([redacted])" }
func (command) String() string      { return "OwnerVerifierCommand([redacted])" }
func (command) GoString() string    { return "OwnerVerifierCommand([redacted])" }

func (value *command) UnmarshalJSON(raw []byte) error {
	type plain command
	var decoded plain
	if identity.Decode(raw, &decoded, true) != nil {
		return io.ErrUnexpectedEOF
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || fields == nil {
		return io.ErrUnexpectedEOF
	}
	_, decoded.expectedPresent = fields["expectedPeerId"]
	*value = command(decoded)
	return nil
}

type reply struct {
	SchemaVersion          int    `json:"schemaVersion"`
	Stage                  string `json:"stage"`
	OK                     bool   `json:"ok"`
	Code                   string `json:"code"`
	OutcomeUnknown         bool   `json:"outcomeUnknown"`
	SetupKey               string `json:"setupKey,omitempty"`
	SetupKeyID             string `json:"setupKeyId,omitempty"`
	PeerOwned              bool   `json:"peerOwned,omitempty"`
	KeyDisabled            bool   `json:"keyDisabled,omitempty"`
	PeerDeleteAcknowledged bool   `json:"peerDeleteAcknowledged,omitempty"`
	KeyDeleteAcknowledged  bool   `json:"keyDeleteAcknowledged,omitempty"`
}

func (reply) String() string   { return "OwnerVerifierReply([redacted])" }
func (reply) GoString() string { return "OwnerVerifierReply([redacted])" }

func frame(reader *bufio.Reader, target any, limit int) error {
	raw, err := reader.ReadSlice('\n')
	defer clear(raw)
	if err != nil || len(raw) > limit || identity.Decode(raw, target, true) != nil {
		return io.ErrUnexpectedEOF
	}
	return nil
}

func writeReply(out io.Writer, value reply) bool {
	value.SchemaVersion = 1
	raw, err := json.Marshal(value)
	if err != nil {
		return false
	}
	raw = append(raw, '\n')
	defer clear(raw)
	n, err := out.Write(raw)
	return err == nil && n == len(raw)
}

// Closing the owned input cancels a blocked pipe read. The helper is joined
// before returning; no background reader or cleanup mutation survives a run.
func run(ctx context.Context, input io.ReadCloser, out io.Writer, factory providerFactory, now func() time.Time) int {
	var once sync.Once
	closeInput := func() { once.Do(func() { input.Close() }) }
	defer closeInput()
	stop, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		select {
		case <-ctx.Done():
			closeInput()
		case <-stop:
		}
	}()
	defer func() { close(stop); <-stopped }()
	reader := bufio.NewReaderSize(input, maxFrame+1)
	var owner ownerInput
	if frame(reader, &owner, maxFrame) != nil || !validOwner(owner) {
		writeReply(out, reply{Stage: "input", Code: "invalid_input"})
		return 1
	}
	client, err := factory(owner.AccountID, owner.Token)
	owner.Token = ""
	if err != nil {
		writeReply(out, closedFailure("input", err))
		return 1
	}
	defer client.Close()
	state := session{client: client, owner: owner, now: now}
	ready := reply{Stage: "ready", OK: true, Code: "ready"}
	if owner.Mode == "resume_fixture" {
		step, cancel := context.WithTimeout(ctx, 45*time.Second)
		ready = state.resumeFixture(step)
		cancel()
	}
	if !writeReply(out, ready) || !ready.OK {
		return 1
	}
	for range maxCommands {
		var request command
		if frame(reader, &request, 1024) != nil || !validCommand(request) {
			code := "invalid_command"
			if ctx.Err() != nil {
				code = "session_expired"
			}
			writeReply(out, reply{Stage: "input", Code: code})
			return 1
		}
		step, cancel := context.WithTimeout(ctx, 45*time.Second)
		result := state.step(step, request)
		cancel()
		if !writeReply(out, result) {
			return 1
		}
		if state.phase == "done" {
			return 0
		}
	}
	writeReply(out, reply{Stage: "input", Code: "command_limit"})
	return 1
}

func privatePipe(file *os.File) bool {
	if file == nil {
		return false
	}
	info, err := file.Stat()
	return err == nil && info.Mode()&os.ModeNamedPipe != 0
}

func mainCode() int {
	if len(os.Args) != 1 || !privatePipe(os.Stdin) || !privatePipe(os.Stdout) {
		fmt.Fprintln(os.Stderr, "private_parent_pipes_required")
		return 2
	}
	signalContext, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	ctx, cancel := context.WithTimeout(signalContext, sessionLifetime)
	defer cancel()
	code := run(ctx, os.Stdin, os.Stdout, cloudProvider, time.Now)
	if code != 0 {
		fmt.Fprintln(os.Stderr, "verifier_session_incomplete")
	}
	return code
}

func main() { os.Exit(mainCode()) }
