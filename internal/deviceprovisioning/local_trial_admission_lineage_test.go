package deviceprovisioning

import (
	"bytes"
	"database/sql"
	"errors"
	"strings"
	"testing"

	"github.com/nd4y/syn443-control-plane/internal/enrollment"
	"github.com/nd4y/syn443-control-plane/internal/identity"
	"github.com/nd4y/syn443-control-plane/internal/invitation"
	"github.com/nd4y/syn443-control-plane/internal/localtrial"
)

func TestLocalTrialAdmissionProofBindsSealedBytesToOriginalAuthority(t *testing.T) {
	store, err := enrollment.NewStore(new(sql.DB), bytes.Repeat([]byte{33}, 32))
	if err != nil {
		t.Fatal(err)
	}
	receipt := invitation.Receipt{Token: strings.Repeat("synthetic", 4), Proof: "synthetic", URI: "https://control.example/v1/control/action", Body: []byte(`{}`), AcceptedAt: 1900000000}
	id := identity.Hash([]byte("synthetic admission evidence"))
	binding, sealed, err := sealLocalTrialOriginalReceipt(store, localTrialAdmissionScope{id: id, until: receipt.AcceptedAt*1000 + 10000}, receipt)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := store.Open(sealed, binding.aad())
	if err != nil || identity.Hash(raw) != binding.digest {
		t.Fatal("exact binding did not open original ciphertext")
	}
	clear(raw)
	for _, change := range []func(*localTrialProofBinding){
		func(b *localTrialProofBinding) { b.admission = binding.digest },
		func(b *localTrialProofBinding) { b.digest = binding.admission },
		func(b *localTrialProofBinding) { b.acceptedAt += 1000 },
		func(b *localTrialProofBinding) { b.principalEnd += 1000 },
	} {
		altered := binding
		change(&altered)
		if raw, err := store.Open(sealed, altered.aad()); err == nil {
			clear(raw)
			t.Fatal("substituted binding opened original ciphertext")
		}
	}
	sealed[0] ^= 1
	if raw, err := store.Open(sealed, binding.aad()); err == nil {
		clear(raw)
		t.Fatal("modified ciphertext was accepted")
	}
}

func TestLocalTrialAdmissionOriginalCommitmentBindsExactReceipt(t *testing.T) {
	r := invitation.Receipt{Token: strings.Repeat("synthetic", 4), Proof: "synthetic proof", URI: "https://control.example/v1/control/action", Body: []byte(`{"version":1}`), AcceptedAt: 1900000000}
	before := bytes.Clone(r.Body)
	first, err := localTrialOriginalReceiptHash(r)
	if err != nil || len(first) != 43 || !bytes.Equal(before, r.Body) {
		t.Fatal("bounded original commitment mutated caller bytes")
	}
	for _, change := range []func(*invitation.Receipt){
		func(v *invitation.Receipt) { v.Token += "different" }, func(v *invitation.Receipt) { v.Proof += "different" },
		func(v *invitation.Receipt) { v.URI += "/different" }, func(v *invitation.Receipt) { v.Body = []byte(`{"version": 1}`) },
		func(v *invitation.Receipt) { v.AcceptedAt++ },
	} {
		copy := r
		change(&copy)
		hash, err := localTrialOriginalReceiptHash(copy)
		if err != nil || hash == first {
			t.Fatal("original receipt fields became interchangeable")
		}
	}
}

func TestLocalTrialAdmissionOriginalCommitmentRejectsUnboundedInput(t *testing.T) {
	valid := invitation.Receipt{Token: strings.Repeat("synthetic", 4), Proof: "synthetic", URI: "https://control.example/v1/control/action", Body: []byte(`{}`), AcceptedAt: 1900000000}
	for _, change := range []func(*invitation.Receipt){
		func(v *invitation.Receipt) { v.Token = "" }, func(v *invitation.Receipt) { v.Token = strings.Repeat("x", 16385) },
		func(v *invitation.Receipt) { v.Proof = "" }, func(v *invitation.Receipt) { v.Proof = strings.Repeat("x", 8193) },
		func(v *invitation.Receipt) { v.URI = "" }, func(v *invitation.Receipt) { v.URI = strings.Repeat("x", 2049) },
		func(v *invitation.Receipt) { v.Body = nil }, func(v *invitation.Receipt) { v.Body = bytes.Repeat([]byte("x"), 2049) },
		func(v *invitation.Receipt) { v.AcceptedAt = 0 }, func(v *invitation.Receipt) { v.AcceptedAt = localtrial.MaxInteger/1000 + 1 },
		func(v *invitation.Receipt) { v.Token = strings.Repeat("\x00", 16384) },
	} {
		copy := valid
		change(&copy)
		if hash, err := localTrialOriginalReceiptHash(copy); hash != "" || !errors.Is(err, enrollment.ErrDenied) {
			t.Fatal("invalid receipt escaped closed denial")
		}
	}
}
