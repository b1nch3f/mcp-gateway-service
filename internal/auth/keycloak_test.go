package auth

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"testing"
)

// TestAgainstKeycloak verifies real tokens from the PoC Keycloak.
//
//	kubectl -n identity-dev port-forward svc/keycloak 8180:8080 &
//	TOKENS_OUT=/tmp/tokens.json python3 ../poc/deploy/identity/check_tokenflow.py
//	GATEWAY_TEST_KEYCLOAK_TOKENS=/tmp/tokens.json go test ./internal/auth/ -run Keycloak
func TestAgainstKeycloak(t *testing.T) {
	path := os.Getenv("GATEWAY_TEST_KEYCLOAK_TOKENS")
	if path == "" {
		t.Skip("GATEWAY_TEST_KEYCLOAK_TOKENS not set")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var tokens struct{ Chat, Exchanged, Service string }
	if err := json.Unmarshal(raw, &tokens); err != nil {
		t.Fatal(err)
	}

	v, err := NewVerifier(context.Background(), Config{
		Issuer:               "http://localhost:8180/realms/poc",
		JWKSURL:              "http://localhost:8180/realms/poc/protocol/openid-connect/certs",
		Audience:             "mcp-gateway",
		ServiceAccountPrefix: "service-account-",
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	emp, err := v.Verify(ctx, tokens.Exchanged)
	if err != nil {
		t.Fatalf("exchanged token: %v", err)
	}
	if emp.AgentID != "agent-backend" || !emp.HasEmployee() || emp.Username != "alice" {
		t.Fatalf("exchanged identity = %+v", emp)
	}

	svc, err := v.Verify(ctx, tokens.Service)
	if err != nil {
		t.Fatalf("service token: %v", err)
	}
	if svc.AgentID != "agent-backend" || svc.HasEmployee() {
		t.Fatalf("service identity = %+v", svc)
	}

	if _, err := v.Verify(ctx, tokens.Chat); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("chat token must be refused by the gateway, err = %v", err)
	}
}
