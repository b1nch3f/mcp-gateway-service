package challenge

import (
	"bytes"
	"errors"
	"testing"
	"time"
)

func baseInput(t *testing.T) Input {
	t.Helper()
	return Input{
		ExecutionID: "ex-42",
		Request:     []byte(`{"server_id":"devices","tool_name":"reboot_device","arguments":{"device_id":"R7"}}`),
		Expiry:      time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC),
		Nonce:       bytes.Repeat([]byte{7}, NonceSize),
	}
}

func TestComputeIsDeterministic(t *testing.T) {
	in := baseInput(t)
	a, err := Compute(in)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Compute(in)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a, b) || len(a) != 32 {
		t.Fatalf("challenge not stable: %x vs %x", a, b)
	}
}

func TestEveryFieldChangesTheChallenge(t *testing.T) {
	base, _ := Compute(baseInput(t))

	mutations := map[string]func(*Input){
		"execution id": func(in *Input) { in.ExecutionID = "ex-43" },
		"request":      func(in *Input) { in.Request = []byte(`{"server_id":"devices","tool_name":"reboot_device","arguments":{"device_id":"R9"}}`) },
		"expiry":       func(in *Input) { in.Expiry = in.Expiry.Add(time.Millisecond) },
		"nonce":        func(in *Input) { in.Nonce = bytes.Repeat([]byte{8}, NonceSize) },
	}
	for name, mutate := range mutations {
		in := baseInput(t)
		mutate(&in)
		got, err := Compute(in)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Equal(got, base) {
			t.Errorf("changing the %s did not change the challenge", name)
		}
	}
}

func TestLengthPrefixPreventsAmbiguity(t *testing.T) {
	// Without length prefixes, moving a byte between adjacent fields could
	// produce the same concatenation.
	a := baseInput(t)
	a.ExecutionID = "ex-4"
	a.Request = append([]byte("2"), a.Request...)

	b := baseInput(t)

	ca, _ := Compute(a)
	cb, _ := Compute(b)
	if bytes.Equal(ca, cb) {
		t.Fatal("shifting bytes between fields produced the same challenge")
	}
}

func TestComputeRejectsBadInput(t *testing.T) {
	in := baseInput(t)
	in.Nonce = []byte{1, 2, 3}
	if _, err := Compute(in); !errors.Is(err, ErrBadNonce) {
		t.Fatalf("err = %v, want ErrBadNonce", err)
	}

	in = baseInput(t)
	in.Request = nil
	if _, err := Compute(in); !errors.Is(err, ErrMissingInput) {
		t.Fatalf("err = %v, want ErrMissingInput", err)
	}
}

func TestNewNonce(t *testing.T) {
	a, err := NewNonce()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := NewNonce()
	if len(a) != NonceSize || bytes.Equal(a, b) {
		t.Fatal("nonces must be 32 random bytes")
	}
}
