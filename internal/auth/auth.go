// Package auth verifies the tokens agents send to the gateway (design §8.1).
//
// Every token must be signed by the identity provider, carry the expected
// issuer, include the gateway in its audience, and not be expired. The
// gateway never trusts identity headers set by an agent.
//
// Two kinds of token arrive:
//   - A background agent's own token (client credentials). The agent is the
//     token's authorized party (azp) and there is no employee.
//   - A chat agent's token for an employee, obtained by token exchange
//     (Entra on-behalf-of, or Keycloak standard token exchange in the PoC).
//     The employee is the subject (sub) and the agent is the azp.
package auth

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/coreos/go-oidc/v3/oidc"
)

// Identity is who is calling, taken only from a verified token.
type Identity struct {
	AgentID    string // the client that obtained the token (azp)
	EmployeeID string // the employee's subject; empty for a background agent
	Username   string // for display and audit only, never for decisions
}

// HasEmployee reports whether the token was issued for an employee.
func (i Identity) HasEmployee() bool { return i.EmployeeID != "" }

// Config describes the identity provider and the gateway's audience.
type Config struct {
	// Issuer must match the token's iss claim exactly.
	Issuer string
	// JWKSURL is where signing keys are fetched. It may differ from the
	// issuer, for example an in-cluster address.
	JWKSURL string
	// Audience is the gateway's identifier, which must appear in aud.
	Audience string
	// ServiceAccountPrefix identifies tokens for an agent's own identity by
	// their preferred_username. Keycloak uses "service-account-".
	ServiceAccountPrefix string
}

// Verifier checks tokens.
type Verifier struct {
	v      *oidc.IDTokenVerifier
	prefix string
}

var (
	ErrMissingToken = errors.New("missing bearer token")
	ErrInvalidToken = errors.New("invalid token")
)

// NewVerifier creates a verifier that fetches and caches signing keys from
// cfg.JWKSURL.
func NewVerifier(ctx context.Context, cfg Config) (*Verifier, error) {
	if cfg.Issuer == "" || cfg.JWKSURL == "" || cfg.Audience == "" {
		return nil, errors.New("issuer, JWKS URL and audience are required")
	}
	keys := oidc.NewRemoteKeySet(ctx, cfg.JWKSURL)
	return &Verifier{
		v: oidc.NewVerifier(cfg.Issuer, keys, &oidc.Config{
			ClientID:             cfg.Audience, // checked against aud
			SupportedSigningAlgs: []string{oidc.RS256, oidc.ES256, oidc.PS256},
		}),
		prefix: cfg.ServiceAccountPrefix,
	}, nil
}

type tokenClaims struct {
	Type              string `json:"typ"`
	AuthorizedParty   string `json:"azp"`
	PreferredUsername string `json:"preferred_username"`
}

// FromAuthorizationHeader extracts the token from "Bearer <token>".
func FromAuthorizationHeader(h string) (string, error) {
	scheme, token, ok := strings.Cut(h, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || strings.TrimSpace(token) == "" {
		return "", ErrMissingToken
	}
	return strings.TrimSpace(token), nil
}

// Verify checks a token and returns the caller's identity.
func (v *Verifier) Verify(ctx context.Context, raw string) (Identity, error) {
	tok, err := v.v.Verify(ctx, raw)
	if err != nil {
		return Identity{}, fmt.Errorf("%w: %v", ErrInvalidToken, err)
	}
	var c tokenClaims
	if err := tok.Claims(&c); err != nil {
		return Identity{}, fmt.Errorf("%w: %v", ErrInvalidToken, err)
	}
	// Only access tokens. An ID token is proof of sign-in for a client, not
	// permission to call the gateway.
	if c.Type != "" && !strings.EqualFold(c.Type, "Bearer") {
		return Identity{}, fmt.Errorf("%w: token type %q is not an access token", ErrInvalidToken, c.Type)
	}
	if c.AuthorizedParty == "" {
		return Identity{}, fmt.Errorf("%w: no authorized party (azp)", ErrInvalidToken)
	}
	if tok.Subject == "" {
		return Identity{}, fmt.Errorf("%w: no subject", ErrInvalidToken)
	}

	id := Identity{AgentID: c.AuthorizedParty, Username: c.PreferredUsername}
	serviceAccount := v.prefix != "" && strings.HasPrefix(c.PreferredUsername, v.prefix)
	if !serviceAccount {
		id.EmployeeID = tok.Subject
	}
	return id, nil
}
