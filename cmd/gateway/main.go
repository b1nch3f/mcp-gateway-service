// Command gateway runs the MCP gateway.
//
// Configuration comes from environment variables:
//
//	GATEWAY_LISTEN                  agent MCP endpoint (default :8080)
//	GATEWAY_UI_LISTEN               chat UI and admin API (default :8081)
//	GATEWAY_DATABASE_URL            PostgreSQL connection URL
//	GATEWAY_OIDC_ISSUER             token issuer, for example http://localhost:8180/realms/poc
//	GATEWAY_OIDC_JWKS_URL           where to fetch signing keys
//	GATEWAY_AUDIENCE                audience of agent tokens (default mcp-gateway)
//	GATEWAY_UI_AUDIENCE             audience of chat UI tokens (default mcp-gateway-ui)
//	GATEWAY_UI_CLIENT_ID            the only client allowed to use the UI API (default gateway-ui)
//	GATEWAY_SERVICE_ACCOUNT_PREFIX  marks an agent's own token (default service-account-)
//	GATEWAY_RP_ID                   passkey relying party ID (default localhost)
//	GATEWAY_RP_ORIGIN               the chat UI's exact origin (default http://localhost:8080)
//	GATEWAY_WORM_ENDPOINT           S3 endpoint for write-once evidence (empty for Amazon S3)
//	GATEWAY_WORM_REGION, GATEWAY_WORM_BUCKET, GATEWAY_WORM_ACCESS_KEY, GATEWAY_WORM_SECRET_KEY
//	GATEWAY_PEOPLE_FILE             people and roles, set at deployment (design §7)
//	GATEWAY_PROCESSING_MAX_AGE      give up on PROCESSING actions after this long (default 30m)
package main

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"mcp-gateway-service/internal/auth"
	"mcp-gateway-service/internal/confirm"
	"mcp-gateway-service/internal/gateway"
	"mcp-gateway-service/internal/mcpserver"
	"mcp-gateway-service/internal/state"
	"mcp-gateway-service/internal/store"
	"mcp-gateway-service/internal/uiapi"
	"mcp-gateway-service/internal/upstream"
	"mcp-gateway-service/internal/worm"
)

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	slog.SetDefault(log)
	if err := run(log); err != nil {
		log.Error("gateway stopped", "err", err)
		os.Exit(1)
	}
}

func run(log *slog.Logger) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	dbURL := os.Getenv("GATEWAY_DATABASE_URL")
	if dbURL == "" {
		return errors.New("GATEWAY_DATABASE_URL is required")
	}
	st, err := store.Open(ctx, dbURL)
	if err != nil {
		return err
	}
	defer st.Close()

	if f := os.Getenv("GATEWAY_PEOPLE_FILE"); f != "" {
		if err := loadPeople(ctx, st, f); err != nil {
			return err
		}
	}

	issuer, jwks := os.Getenv("GATEWAY_OIDC_ISSUER"), os.Getenv("GATEWAY_OIDC_JWKS_URL")
	prefix := env("GATEWAY_SERVICE_ACCOUNT_PREFIX", "service-account-")
	agentVerifier, err := auth.NewVerifier(ctx, auth.Config{Issuer: issuer, JWKSURL: jwks,
		Audience: env("GATEWAY_AUDIENCE", "mcp-gateway"), ServiceAccountPrefix: prefix})
	if err != nil {
		return err
	}
	uiVerifier, err := auth.NewVerifier(ctx, auth.Config{Issuer: issuer, JWKSURL: jwks,
		Audience: env("GATEWAY_UI_AUDIENCE", "mcp-gateway-ui"), ServiceAccountPrefix: prefix})
	if err != nil {
		return err
	}

	evidence := worm.NewS3(worm.S3Config{
		Endpoint: os.Getenv("GATEWAY_WORM_ENDPOINT"), Region: env("GATEWAY_WORM_REGION", "us-east-1"),
		Bucket: env("GATEWAY_WORM_BUCKET", "gateway-evidence"), AccessKey: os.Getenv("GATEWAY_WORM_ACCESS_KEY"),
		SecretKey: os.Getenv("GATEWAY_WORM_SECRET_KEY"), PathStyle: os.Getenv("GATEWAY_WORM_ENDPOINT") != "",
	})
	if err := evidence.EnsureBucket(ctx); err != nil {
		return err
	}

	rpOrigin := env("GATEWAY_RP_ORIGIN", "http://localhost:8080")
	wa, err := confirm.NewWebAuthn(env("GATEWAY_RP_ID", "localhost"), "MCP Gateway", []string{rpOrigin})
	if err != nil {
		return err
	}

	gw := &gateway.Gateway{
		Store:    st,
		Upstream: upstream.New(&http.Client{Timeout: 60 * time.Second}),
		IsUnsent: func(err error) bool { return errors.Is(err, upstream.ErrNotSent) },
		Log:      log,
	}
	confirmSvc := &confirm.Service{Store: st, WebAuthn: wa, WORM: evidence,
		OnApproved: func(e *store.Execution) { go gw.RunApproved(context.WithoutCancel(ctx), e.ID) }}
	gw.Approver = confirmSvc

	agentMux := http.NewServeMux()
	(&mcpserver.Handler{Verifier: agentVerifier, Gateway: gw, Log: log}).Register(agentMux)
	agentMux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })

	ui := &uiapi.Handler{Verifier: uiVerifier, ClientID: env("GATEWAY_UI_CLIENT_ID", "gateway-ui"),
		AllowedOrigin: rpOrigin, Confirm: confirmSvc, Store: st, Log: log}

	maxAge, err := time.ParseDuration(env("GATEWAY_PROCESSING_MAX_AGE", "30m"))
	if err != nil {
		return err
	}
	go background(ctx, st, gw, maxAge, log)

	servers := []*http.Server{
		newServer(env("GATEWAY_LISTEN", ":8080"), agentMux),
		newServer(env("GATEWAY_UI_LISTEN", ":8081"), ui.Routes()),
	}
	errc := make(chan error, len(servers))
	for _, s := range servers {
		go func(s *http.Server) { errc <- s.ListenAndServe() }(s)
		log.Info("listening", "addr", s.Addr)
	}
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	for _, s := range servers {
		_ = s.Shutdown(shutdown)
	}
	return nil
}

func newServer(addr string, h http.Handler) *http.Server {
	return &http.Server{Addr: addr, Handler: h, ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout: 30 * time.Second, WriteTimeout: 90 * time.Second, IdleTimeout: 120 * time.Second}
}

// loadPeople applies the people and roles file. Roles are granted only through
// this deployment-controlled file, never by other admins (design §7).
func loadPeople(ctx context.Context, st *store.Store, path string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var people []store.Person
	if err := json.Unmarshal(b, &people); err != nil {
		return err
	}
	for _, p := range people {
		if err := st.UpsertPerson(ctx, "deployment", p); err != nil {
			return err
		}
	}
	return nil
}

// background expires requests, runs confirmed requests that were not started
// (for example after a crash), tracks PROCESSING actions, and marks requests
// stuck in EXECUTING as UNKNOWN. It never resends anything.
func background(ctx context.Context, st *store.Store, gw *gateway.Gateway, maxAge time.Duration, log *slog.Logger) {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if n, err := st.ExpireDue(ctx); err != nil {
			log.Error("expire requests", "err", err)
		} else if n > 0 {
			log.Info("expired requests", "count", n)
		}
		if ids, err := st.MarkStaleUnknown(ctx, 2*time.Minute); err != nil {
			log.Error("mark stale requests", "err", err)
		} else if len(ids) > 0 {
			log.Warn("requests with no recorded outcome marked UNKNOWN", "execution_ids", ids)
		}
		if ids, err := st.ListByState(ctx, state.Approved, 50); err == nil {
			for _, id := range ids {
				gw.RunApproved(ctx, id)
			}
		}
		if ids, err := st.ListByState(ctx, state.Processing, 50); err == nil {
			for _, id := range ids {
				gw.TrackProcessing(ctx, id, maxAge)
			}
		}
	}
}
