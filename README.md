# MCP Gateway Service

The MCP gateway sits between agents and MCP servers. It requires a human to confirm protected tool calls with a passkey, then runs exactly the confirmed request, at most once.

Design: `../runtime_hook/mcp_gateway.design.md`.

## Status

Early PoC. All packages below have tests, and they pass.

| Package | Purpose | Design section |
|---|---|---|
| `internal/request` | Parses tool arguments once, rejects duplicate keys and other ambiguous input, preserves exact numbers, and makes hidden characters visible for display | §9 |
| `internal/challenge` | Calculates the passkey challenge from the exact stored request | §10.1 |
| `internal/state` | Lists the allowed request state changes | §11 |
| `internal/pii` | Finds and redacts personal data | §9.1 |
| `internal/auth` | Verifies agent tokens from the identity provider (signature, issuer, audience, expiry, access-token type) and returns the agent and, for chat requests, the employee | §8.1 |
| `internal/mcpproto` | JSON-RPC and MCP message types | §12 |
| `internal/upstream` | Calls tools on MCP servers (Streamable HTTP, JSON or event-stream replies). Never retries; reports whether a failed call certainly did not run or may have run | §11 |
| `internal/gateway` | The decision path: allow, deny or store for confirmation; schema and personal data checks; dispatch at most once; result classification and redaction; `get_execution_result` and `submit_approval` | §8–§12 |
| `internal/mcpserver` | The agent-facing endpoint `POST /mcp/{server}`: token check, strict parsing, allowed methods only | §12 |
| `internal/confirm` | Passkeys: supervised enrolment with single-use codes; approval card data with a challenge calculated from the stored request; verification of confirmations; write-once evidence before any approval | §7, §10 |
| `internal/worm` | Write-once evidence in S3 Object Lock, compliance mode; no overwrites | §10.1 |
| `internal/uiapi` | Chat UI and admin API on its own port; accepts only tokens issued for it; role checks for admins | §4, §7, §10 |
| `cmd/gateway` | Runs both endpoints, loads people and roles from a deployment file, and runs the background jobs: expiry, starting confirmed requests, tracking `PROCESSING`, marking stuck requests `UNKNOWN` | §11 |
| `internal/store` | Tool registry (settings, allowed agents, expiry, personal data exemptions; redaction on unless turned off), people with one role each, admin changes audited. PostgreSQL schema; conditional state changes saved with audit events; confirmation in one transaction; claim for dispatch at most once; expiry and stale-request handling | §7, §10, §11, §14 |

## Requirements

- Go 1.25 or later.

## Test

Unit tests:

```sh
go test ./...
```

Database tests need PostgreSQL. A development instance runs in k3s:

```sh
kubectl apply -f deploy/dev/postgres.yaml
kubectl -n mcp-gateway-dev port-forward svc/postgres 55432:5432 &
GATEWAY_TEST_DATABASE_URL=postgres://gateway:gateway-dev@localhost:55432/gateway go test -race ./internal/store/
```

**Host requirement:** this host's built-in container AppArmor profile blocks signals between processes in the same container, because container processes carry a stacked label (`<profile>//&unconfined`). PostgreSQL cannot start under it. Load the fixed profile once, as root:

```sh
sudo cp deploy/dev/apparmor/k3s-container /etc/apparmor.d/k3s-container
sudo apparmor_parser -r /etc/apparmor.d/k3s-container
```

The built-in profile also blocks the `SIGURG` signal Go programs send to their own threads, so **every pod we deploy sets this profile for the whole pod**, which also covers Istio's sidecar:

```yaml
spec:
  securityContext:
    appArmorProfile:
      type: Localhost
      localhostProfile: k3s-container
```

k3s's own pods (CoreDNS, metrics-server) still use the built-in profile.

Token checks against the PoC Keycloak (`../poc/deploy/identity`):

```sh
kubectl -n identity-dev port-forward svc/keycloak 8180:8080 &
TOKENS_OUT=/tmp/tokens.json python3 ../poc/deploy/identity/check_tokenflow.py
GATEWAY_TEST_KEYCLOAK_TOKENS=/tmp/tokens.json go test ./internal/auth/ -run Keycloak
```

Write-once store tests (`deploy/dev/worm-s3.yaml`):

```sh
kubectl -n mcp-gateway-dev port-forward svc/worm-s3 57070:7070 &
GATEWAY_TEST_WORM_ENDPOINT=http://localhost:57070 go test ./internal/worm/
```

## Run locally

With port-forwards to PostgreSQL (55432), Keycloak (8180) and the write-once store (57070):

```sh
GATEWAY_LISTEN=127.0.0.1:18080 GATEWAY_UI_LISTEN=127.0.0.1:18081 \
GATEWAY_DATABASE_URL=postgres://gateway:gateway-dev@localhost:55432/gateway \
GATEWAY_OIDC_ISSUER=http://localhost:8180/realms/poc \
GATEWAY_OIDC_JWKS_URL=http://localhost:8180/realms/poc/protocol/openid-connect/certs \
GATEWAY_WORM_ENDPOINT=http://localhost:57070 GATEWAY_WORM_ACCESS_KEY=gateway-worm \
GATEWAY_WORM_SECRET_KEY=gateway-worm-dev-secret \
GATEWAY_PEOPLE_FILE=../poc/deploy/identity/people.json \
go run ./cmd/gateway
python3 scripts/smoke_live.py
```

## Deploy to k3s

Needs the `k3s-container` AppArmor profile, BuildKit and Istio (below), plus the PoC Keycloak (`../poc/deploy/identity`).

```sh
# Image
buildctl --addr unix:///run/buildkit/buildkitd.sock build --frontend dockerfile.v0 \
  --local context=. --local dockerfile=. --output type=image,name=docker.io/local/mcp-gateway:dev

# Dependencies, mesh security and the gateway
kubectl apply -f deploy/dev/postgres.yaml -f deploy/dev/worm-s3.yaml
kubectl label namespace mcp-gateway-dev istio-injection=enabled --overwrite
kubectl apply -f deploy/dev/mesh-security.yaml -f deploy/gateway/gateway.yaml
kubectl -n mcp-gateway create configmap mcp-gateway-people \
  --from-file=people.json=../poc/deploy/identity/people.json --dry-run=client -o yaml | kubectl apply -f -
```

| Endpoint | Reachable from | How to reach it locally |
|---|---|---|
| Agent MCP endpoint (8080) | Only the Istio ingress gateway, at `/mcp/{server}` | `kubectl -n istio-system port-forward svc/istio-ingressgateway 18080:80` |
| Chat UI and admin API (8081) | Nothing in the cluster | `kubectl -n mcp-gateway port-forward svc/mcp-gateway 18081:8081` |
| PostgreSQL, write-once store | Only the gateway's service account | Port-forward for tests |

With those two port-forwards and Keycloak's (8180), `python3 scripts/smoke_live.py` tests the deployed gateway.

Checked on 2026-12-02: from pods inside the mesh, direct calls to the gateway's agent port, its UI API, the write-once store and PostgreSQL are refused (403 or connection closed, even with the right database password). From pods outside the mesh, strict mTLS resets them. Through the ingress, the agent endpoint requires a token and the UI API is not routed.

## Istio

```sh
istioctl install -f deploy/dev/istio.yaml -y
```

This runs istiod and the ingress gateway under `k3s-container`, makes sidecars refuse traffic to destinations outside the mesh, and **turns off automatic retries mesh-wide**. Istio's default retries failed requests twice, including POSTs, which could run a tool call twice. The ingress gateway service is `ClusterIP`, so nothing is exposed outside the machine.

## Next

1. Email notifications (deferred).
2. Admin access with SSO plus a passkey (design §7). Admins currently need only SSO.
3. Tests for the `PROCESSING` tracker and the UI API handlers.
