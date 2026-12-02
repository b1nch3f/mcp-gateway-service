// Package challenge computes the WebAuthn challenge for a confirmation.
//
// The challenge is a SHA-256 hash of the exact stored request, so the
// employee's passkey signature covers what they confirmed. Anyone holding the
// saved inputs can recompute it later without trusting the gateway
// (design §10.1).
//
//	challenge = SHA-256( field("mcp-gateway-approval")
//	                   + field(execution_id)
//	                   + field(stored request bytes)
//	                   + field(expiry as Unix milliseconds, 8 bytes big-endian)
//	                   + field(nonce, 32 random bytes) )
//
// field(x) is x prefixed with its length as 8 bytes big-endian, so different
// inputs can never produce the same combined value.
package challenge

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"hash"
	"time"
)

// Label separates these challenges from any other use of the same passkey.
const Label = "mcp-gateway-approval"

// NonceSize is the length of the random nonce in bytes.
const NonceSize = 32

// Input holds everything the challenge is calculated from. All of it must be
// saved as evidence.
type Input struct {
	ExecutionID string
	Request     []byte // exact stored request bytes
	Expiry      time.Time
	Nonce       []byte
}

var (
	ErrBadNonce     = errors.New("nonce must be 32 bytes")
	ErrMissingInput = errors.New("execution ID and request are required")
)

// NewNonce returns 32 random bytes from the operating system's secure source.
func NewNonce() ([]byte, error) {
	n := make([]byte, NonceSize)
	if _, err := rand.Read(n); err != nil {
		return nil, err
	}
	return n, nil
}

// Compute returns the challenge for in.
func Compute(in Input) ([]byte, error) {
	if len(in.Nonce) != NonceSize {
		return nil, ErrBadNonce
	}
	if in.ExecutionID == "" || len(in.Request) == 0 {
		return nil, ErrMissingInput
	}

	var expiry [8]byte
	binary.BigEndian.PutUint64(expiry[:], uint64(in.Expiry.UnixMilli()))

	h := sha256.New()
	writeField(h, []byte(Label))
	writeField(h, []byte(in.ExecutionID))
	writeField(h, in.Request)
	writeField(h, expiry[:])
	writeField(h, in.Nonce)
	return h.Sum(nil), nil
}

func writeField(h hash.Hash, b []byte) {
	var length [8]byte
	binary.BigEndian.PutUint64(length[:], uint64(len(b)))
	h.Write(length[:]) // hash.Hash.Write never returns an error
	h.Write(b)
}
