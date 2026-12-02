package auth

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const (
	issuer   = "http://localhost:8180/realms/poc"
	audience = "mcp-gateway"
)

type idp struct {
	key    *rsa.PrivateKey
	server *httptest.Server
}

func newIDP(t *testing.T) *idp {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p := &idp{key: key}
	p.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		set := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"}}}
		_ = json.NewEncoder(w).Encode(set)
	}))
	t.Cleanup(p.server.Close)
	return p
}

func sign(t *testing.T, key *rsa.PrivateKey, alg jose.SignatureAlgorithm, claims map[string]any) string {
	t.Helper()
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: key},
		(&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "k1"))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := jwt.Signed(signer).Claims(claims).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func baseClaims() map[string]any {
	now := time.Now()
	return map[string]any{
		"iss":                issuer,
		"aud":                audience,
		"sub":                "a717ae50-5720-4106-8d1e-53dca3db28e9",
		"azp":                "agent-backend",
		"typ":                "Bearer",
		"preferred_username": "alice",
		"iat":                now.Unix(),
		"exp":                now.Add(5 * time.Minute).Unix(),
	}
}

func newVerifier(t *testing.T, p *idp) *Verifier {
	t.Helper()
	v, err := NewVerifier(context.Background(), Config{
		Issuer: issuer, JWKSURL: p.server.URL, Audience: audience, ServiceAccountPrefix: "service-account-",
	})
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestEmployeeTokenFromExchange(t *testing.T) {
	p := newIDP(t)
	id, err := newVerifier(t, p).Verify(context.Background(), sign(t, p.key, jose.RS256, baseClaims()))
	if err != nil {
		t.Fatal(err)
	}
	if id.AgentID != "agent-backend" || id.EmployeeID != "a717ae50-5720-4106-8d1e-53dca3db28e9" || !id.HasEmployee() {
		t.Fatalf("identity = %+v", id)
	}
}

func TestBackgroundAgentToken(t *testing.T) {
	p := newIDP(t)
	c := baseClaims()
	c["sub"] = "2eaa1172-f8ea-4afd-a263-9ddd29ff874f"
	c["preferred_username"] = "service-account-agent-backend"
	c["aud"] = []string{"mcp-gateway", "account"}
	id, err := newVerifier(t, p).Verify(context.Background(), sign(t, p.key, jose.RS256, c))
	if err != nil {
		t.Fatal(err)
	}
	if id.AgentID != "agent-backend" || id.HasEmployee() {
		t.Fatalf("identity = %+v", id)
	}
}

func TestRejectedTokens(t *testing.T) {
	p := newIDP(t)
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	v := newVerifier(t, p)

	cases := map[string]func() string{
		"chat token meant for the agent backend": func() string {
			c := baseClaims()
			c["aud"] = "agent-backend"
			return sign(t, p.key, jose.RS256, c)
		},
		"wrong issuer": func() string {
			c := baseClaims()
			c["iss"] = "http://evil.example/realms/poc"
			return sign(t, p.key, jose.RS256, c)
		},
		"expired": func() string {
			c := baseClaims()
			c["exp"] = time.Now().Add(-time.Minute).Unix()
			return sign(t, p.key, jose.RS256, c)
		},
		"signed by another key": func() string {
			return sign(t, other, jose.RS256, baseClaims())
		},
		"ID token instead of access token": func() string {
			c := baseClaims()
			c["typ"] = "ID"
			return sign(t, p.key, jose.RS256, c)
		},
		"no azp": func() string {
			c := baseClaims()
			delete(c, "azp")
			return sign(t, p.key, jose.RS256, c)
		},
		"HS256 signed with a guessable secret": func() string {
			signer, _ := jose.NewSigner(jose.SigningKey{Algorithm: jose.HS256, Key: []byte("mcp-gateway-dev-secret")}, nil)
			raw, _ := jwt.Signed(signer).Claims(baseClaims()).Serialize()
			return raw
		},
		"garbage": func() string { return "not.a.token" },
	}
	for name, mk := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := v.Verify(context.Background(), mk()); !errors.Is(err, ErrInvalidToken) {
				t.Fatalf("err = %v, want ErrInvalidToken", err)
			}
		})
	}
}

func TestFromAuthorizationHeader(t *testing.T) {
	if tok, err := FromAuthorizationHeader("Bearer abc.def.ghi"); err != nil || tok != "abc.def.ghi" {
		t.Fatalf("tok=%q err=%v", tok, err)
	}
	for _, h := range []string{"", "Bearer", "Bearer ", "Basic abc", "abc"} {
		if _, err := FromAuthorizationHeader(h); !errors.Is(err, ErrMissingToken) {
			t.Errorf("header %q: err = %v", h, err)
		}
	}
}
