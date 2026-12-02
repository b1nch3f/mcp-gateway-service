package confirm

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/go-webauthn/webauthn/protocol"

	"mcp-gateway-service/internal/worm"
)

// softAuth is a software passkey for tests. It produces real WebAuthn
// registration and assertion responses.
type softAuth struct {
	key       *ecdsa.PrivateKey
	credID    []byte
	signCount uint32
	rpID      string
	origin    string
}

func newSoftAuth(t *testing.T, rpID, origin string) *softAuth {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := make([]byte, 32)
	_, _ = rand.Read(id)
	return &softAuth{key: key, credID: id, rpID: rpID, origin: origin}
}

var b64 = base64.RawURLEncoding.EncodeToString

func (a *softAuth) authData(flags byte, attested []byte) []byte {
	rp := sha256.Sum256([]byte(a.rpID))
	out := append([]byte{}, rp[:]...)
	out = append(out, flags)
	var c [4]byte
	binary.BigEndian.PutUint32(c[:], a.signCount)
	out = append(out, c[:]...)
	return append(out, attested...)
}

const (
	flagUP = 0x01
	flagUV = 0x04
	flagAT = 0x40
)

func (a *softAuth) register(t *testing.T, creation *protocol.CredentialCreation) []byte {
	t.Helper()
	cdj, _ := json.Marshal(map[string]any{
		"type": "webauthn.create", "challenge": b64(creation.Response.Challenge), "origin": a.origin, "crossOrigin": false,
	})
	x := a.key.PublicKey.X.FillBytes(make([]byte, 32))
	y := a.key.PublicKey.Y.FillBytes(make([]byte, 32))
	cose, err := cbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: x, -3: y})
	if err != nil {
		t.Fatal(err)
	}
	attested := make([]byte, 16) // AAGUID: all zero
	var l [2]byte
	binary.BigEndian.PutUint16(l[:], uint16(len(a.credID)))
	attested = append(attested, l[:]...)
	attested = append(attested, a.credID...)
	attested = append(attested, cose...)
	att, err := cbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": a.authData(flagUP|flagUV|flagAT, attested)})
	if err != nil {
		t.Fatal(err)
	}
	out, _ := json.Marshal(map[string]any{
		"id": b64(a.credID), "rawId": b64(a.credID), "type": "public-key",
		"response": map[string]any{"clientDataJSON": b64(cdj), "attestationObject": b64(att), "transports": []string{"internal"}},
	})
	return out
}

type assertOpts struct {
	noUV       bool
	origin     string
	challenge  []byte
	userHandle []byte
}

func (a *softAuth) assert(t *testing.T, assertion *protocol.CredentialAssertion, userHandle []byte, o assertOpts) []byte {
	t.Helper()
	chal := []byte(assertion.Response.Challenge)
	if o.challenge != nil {
		chal = o.challenge
	}
	origin := a.origin
	if o.origin != "" {
		origin = o.origin
	}
	if o.userHandle != nil {
		userHandle = o.userHandle
	}
	cdj, _ := json.Marshal(map[string]any{"type": "webauthn.get", "challenge": b64(chal), "origin": origin, "crossOrigin": false})
	flags := byte(flagUP | flagUV)
	if o.noUV {
		flags = flagUP
	}
	a.signCount++
	ad := a.authData(flags, nil)
	cdh := sha256.Sum256(cdj)
	digest := sha256.Sum256(append(append([]byte{}, ad...), cdh[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, a.key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	out, _ := json.Marshal(map[string]any{
		"id": b64(a.credID), "rawId": b64(a.credID), "type": "public-key",
		"response": map[string]any{
			"clientDataJSON": b64(cdj), "authenticatorData": b64(ad), "signature": b64(sig), "userHandle": b64(userHandle),
		},
	})
	return out
}

// memWORM is an in-memory write-once store with the same rules as S3 Object
// Lock in compliance mode.
type memWORM struct {
	mu      sync.Mutex
	objects map[string][]byte
	until   map[string]time.Time
	failPut bool
}

func newMemWORM() *memWORM {
	return &memWORM{objects: map[string][]byte{}, until: map[string]time.Time{}}
}

func (m *memWORM) Put(_ context.Context, key string, body []byte, until time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failPut {
		return errors.New("storage unavailable")
	}
	if _, ok := m.objects[key]; ok {
		return worm.ErrExists
	}
	m.objects[key] = append([]byte{}, body...)
	m.until[key] = until
	return nil
}

func (m *memWORM) ExtendRetention(_ context.Context, key string, until time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cur, ok := m.until[key]
	if !ok {
		return errors.New("no such record")
	}
	if until.Before(cur) {
		return errors.New("retention can only be extended")
	}
	m.until[key] = until
	return nil
}

func (m *memWORM) Get(_ context.Context, key string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	b, ok := m.objects[key]
	if !ok {
		return nil, errors.New("no such record")
	}
	return b, nil
}
