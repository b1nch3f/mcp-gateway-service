package confirm

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"

	"mcp-gateway-service/internal/auth"
	"mcp-gateway-service/internal/challenge"
	"mcp-gateway-service/internal/gateway"
	"mcp-gateway-service/internal/state"
	"mcp-gateway-service/internal/store"
	"mcp-gateway-service/internal/upstream"
)

const (
	rpID   = "localhost"
	origin = "http://localhost:8080"
)

func rid(p string) string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return p + hex.EncodeToString(b)
}

// recordingMCP accepts tool calls and remembers their _meta.
type recordingMCP struct {
	mu    sync.Mutex
	metas []map[string]any
}

func (f *recordingMCP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodDelete {
		return
	}
	var req struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
		Params struct {
			Meta map[string]any `json:"_meta"`
		} `json:"params"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	w.Header().Set("Content-Type", "application/json")
	switch req.Method {
	case "initialize":
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{}}`, req.ID)
	case "notifications/initialized":
		w.WriteHeader(http.StatusAccepted)
	case "tools/call":
		f.mu.Lock()
		f.metas = append(f.metas, req.Params.Meta)
		f.mu.Unlock()
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"content":[{"type":"text","text":"rebooting"}],"structuredContent":{"status":"PROCESSING"}}}`, req.ID)
	}
}

type fixture struct {
	st      *store.Store
	gw      *gateway.Gateway
	svc     *Service
	worm    *memWORM
	mcp     *recordingMCP
	server  string
	alice   auth.Identity
	bob     auth.Identity
	adminID string
	aliceKey *softAuth
}

func setup(t *testing.T) *fixture {
	t.Helper()
	dbURL := os.Getenv("GATEWAY_TEST_DATABASE_URL")
	if dbURL == "" {
		t.Skip("GATEWAY_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	st, err := store.Open(ctx, dbURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)

	mcp := &recordingMCP{}
	mcpSrv := httptest.NewServer(mcp)
	t.Cleanup(mcpSrv.Close)

	f := &fixture{st: st, worm: newMemWORM(), mcp: mcp, server: rid("devices-"), adminID: rid("uma-")}
	f.alice = auth.Identity{AgentID: "agent-backend", EmployeeID: rid("alice-")}
	f.bob = auth.Identity{AgentID: "agent-backend", EmployeeID: rid("bob-")}

	must(t, st.UpsertServer(ctx, "rick", store.Server{ID: f.server, URL: mcpSrv.URL}))
	must(t, st.UpsertTool(ctx, "rick", store.Tool{
		ServerID: f.server, Name: "reboot_device", Description: "Reboot a router",
		InputSchema: json.RawMessage(`{"type":"object","properties":{"device_id":{"type":"string","pattern":"^R[0-9]+$"}},"required":["device_id"],"additionalProperties":false}`),
		Setting:     store.RequireApproval, AllowedAgents: []string{"agent-backend"},
	}))
	for id, role := range map[string]store.Role{f.alice.EmployeeID: store.RoleEmployee, f.bob.EmployeeID: store.RoleEmployee, f.adminID: store.RoleUserAdmin} {
		must(t, st.UpsertPerson(ctx, "deploy", store.Person{ID: id, DisplayName: id, Role: role, Active: true}))
	}

	wa, err := NewWebAuthn(rpID, "MCP Gateway", []string{origin})
	must(t, err)
	f.gw = &gateway.Gateway{Store: st, Upstream: upstream.New(mcpSrv.Client()),
		IsUnsent: func(err error) bool { return errors.Is(err, upstream.ErrNotSent) }}
	f.svc = &Service{Store: st, WebAuthn: wa, WORM: f.worm,
		OnApproved: func(e *store.Execution) { f.gw.RunApproved(context.Background(), e.ID) }}
	f.gw.Approver = f.svc
	return f
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func (f *fixture) enrol(t *testing.T, who auth.Identity) *softAuth {
	t.Helper()
	ctx := context.Background()
	code, _, err := f.svc.IssueCode(ctx, f.adminID, who.EmployeeID)
	must(t, err)
	sessionID, creation, err := f.svc.BeginEnrolment(ctx, who.EmployeeID, code)
	must(t, err)
	key := newSoftAuth(t, rpID, origin)
	must(t, f.svc.FinishEnrolment(ctx, who.EmployeeID, sessionID, key.register(t, creation)))
	return key
}

func (f *fixture) pending(t *testing.T, who auth.Identity, device string) string {
	t.Helper()
	res, err := f.gw.CallTool(context.Background(), f.server, who, "reboot_device", json.RawMessage(`{"device_id":"`+device+`"}`))
	must(t, err)
	m, _ := res.StructuredContent.(map[string]any)
	if m["status"] != "PENDING" {
		t.Fatalf("not pending: %+v", res)
	}
	return m["execution_id"].(string)
}

func TestEnrolment(t *testing.T) {
	f := setup(t)
	ctx := context.Background()

	if _, _, err := f.svc.IssueCode(ctx, f.alice.EmployeeID, f.bob.EmployeeID); err == nil {
		t.Fatal("an employee issued an enrolment code")
	}
	if _, _, err := f.svc.IssueCode(ctx, f.adminID, f.adminID); err == nil {
		t.Fatal("an admin issued a code for themselves")
	}

	code, _, err := f.svc.IssueCode(ctx, f.adminID, f.alice.EmployeeID)
	must(t, err)
	if _, _, err := f.svc.BeginEnrolment(ctx, f.bob.EmployeeID, code); err == nil {
		t.Fatal("bob used alice's code")
	}
	if _, _, err := f.svc.BeginEnrolment(ctx, f.alice.EmployeeID, "WRONG-CODE-0000-0000"); err == nil {
		t.Fatal("wrong code accepted")
	}
	sessionID, creation, err := f.svc.BeginEnrolment(ctx, f.alice.EmployeeID, strings.ToLower(code))
	must(t, err)
	key := newSoftAuth(t, rpID, origin)
	must(t, f.svc.FinishEnrolment(ctx, f.alice.EmployeeID, sessionID, key.register(t, creation)))

	if _, err := f.worm.Get(ctx, EnrolmentKey(key.credID)); err != nil {
		t.Fatalf("no write-once enrolment record: %v", err)
	}
	if _, _, err := f.svc.BeginEnrolment(ctx, f.alice.EmployeeID, code); err == nil {
		t.Fatal("enrolment code worked twice")
	}
	if err := f.svc.FinishEnrolment(ctx, f.alice.EmployeeID, sessionID, key.register(t, creation)); err == nil {
		t.Fatal("enrolment session worked twice")
	}
}

func TestConfirmation(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	aliceKey := f.enrol(t, f.alice)
	bobKey := f.enrol(t, f.bob)
	handle := []byte(f.alice.EmployeeID)

	exID := f.pending(t, f.alice, "R7")

	t.Run("only the requester can see it", func(t *testing.T) {
		if _, err := f.svc.ViewRequest(ctx, f.bob.EmployeeID, exID); !errors.Is(err, ErrNotFound) {
			t.Fatalf("bob err = %v", err)
		}
	})

	view, err := f.svc.ViewRequest(ctx, f.alice.EmployeeID, exID)
	must(t, err)
	if view.ToolName != "reboot_device" || view.Arguments.(map[string]any)["device_id"] != "R7" || view.PublicKey == nil {
		t.Fatalf("view = %+v", view)
	}

	t.Run("challenge is made from the stored request", func(t *testing.T) {
		e, _ := f.st.GetExecution(ctx, exID)
		c, err := f.st.GetChallenge(ctx, view.PublicKey.Response.Challenge)
		must(t, err)
		want, _ := challenge.Compute(challenge.Input{ExecutionID: e.ID, Request: e.Request, Expiry: e.ExpiresAt, Nonce: c.Nonce})
		if string(want) != string(view.PublicKey.Response.Challenge) {
			t.Fatal("challenge does not match the stored request")
		}
	})

	refusals := map[string]func() (auth.Identity, []byte){
		"no user verification": func() (auth.Identity, []byte) {
			return f.alice, aliceKey.assert(t, view.PublicKey, handle, assertOpts{noUV: true})
		},
		"wrong origin": func() (auth.Identity, []byte) {
			return f.alice, aliceKey.assert(t, view.PublicKey, handle, assertOpts{origin: "http://evil.localhost:9999"})
		},
		"another employee's passkey": func() (auth.Identity, []byte) {
			return f.alice, bobKey.assert(t, view.PublicKey, handle, assertOpts{})
		},
		"submitted for another employee": func() (auth.Identity, []byte) {
			return f.bob, aliceKey.assert(t, view.PublicKey, handle, assertOpts{})
		},
		"made-up challenge": func() (auth.Identity, []byte) {
			return f.alice, aliceKey.assert(t, view.PublicKey, handle, assertOpts{challenge: []byte("0123456789abcdef0123456789abcdef")})
		},
		"other agent": func() (auth.Identity, []byte) {
			return auth.Identity{AgentID: "other-agent", EmployeeID: f.alice.EmployeeID}, aliceKey.assert(t, view.PublicKey, handle, assertOpts{})
		},
	}
	for name, mk := range refusals {
		t.Run("refused: "+name, func(t *testing.T) {
			id, cred := mk()
			if _, err := f.svc.SubmitApproval(ctx, id, exID, cred); err == nil {
				t.Fatal("accepted")
			}
			e, _ := f.st.GetExecution(ctx, exID)
			if e.State != state.Pending {
				t.Fatalf("state = %s", e.State)
			}
		})
	}

	t.Run("evidence failure approves nothing", func(t *testing.T) {
		f.worm.failPut = true
		defer func() { f.worm.failPut = false }()
		if _, err := f.svc.SubmitApproval(ctx, f.alice, exID, aliceKey.assert(t, view.PublicKey, handle, assertOpts{})); err == nil {
			t.Fatal("approved without evidence")
		}
		e, _ := f.st.GetExecution(ctx, exID)
		if e.State != state.Pending {
			t.Fatalf("state = %s", e.State)
		}
	})

	var valid []byte
	t.Run("valid confirmation approves, records evidence and dispatches once", func(t *testing.T) {
		valid = aliceKey.assert(t, view.PublicKey, handle, assertOpts{})
		e, err := f.svc.SubmitApproval(ctx, f.alice, exID, valid)
		must(t, err)
		if e.State != state.Approved {
			t.Fatalf("state = %s", e.State)
		}
		if _, err := f.worm.Get(ctx, ConfirmationKey(exID)); err != nil {
			t.Fatalf("no write-once evidence: %v", err)
		}
		final, _ := f.st.GetExecution(ctx, exID)
		if final.State != state.Processing {
			t.Fatalf("after dispatch state = %s, want PROCESSING", final.State)
		}
		if len(f.mcp.metas) != 1 || f.mcp.metas[0]["gateway/approver_id"] != f.alice.EmployeeID ||
			f.mcp.metas[0]["gateway/execution_id"] != exID {
			t.Fatalf("MCP server saw %v", f.mcp.metas)
		}
	})

	t.Run("replayed confirmation is refused", func(t *testing.T) {
		if _, err := f.svc.SubmitApproval(ctx, f.alice, exID, valid); err == nil {
			t.Fatal("replay accepted")
		}
		if len(f.mcp.metas) != 1 {
			t.Fatal("dispatched twice")
		}
	})

	t.Run("changed stored request is refused", func(t *testing.T) {
		id2 := f.pending(t, f.alice, "R8")
		v2, err := f.svc.ViewRequest(ctx, f.alice.EmployeeID, id2)
		must(t, err)
		// Someone with database access changes the device after the challenge was issued.
		if _, err := f.st.Pool().Exec(ctx, `UPDATE executions SET request = convert_to(replace(convert_from(request,'UTF8'),'R8','R9'),'UTF8') WHERE execution_id = $1`, id2); err != nil {
			t.Fatal(err)
		}
		_, err = f.svc.SubmitApproval(ctx, f.alice, id2, aliceKey.assert(t, v2.PublicKey, handle, assertOpts{}))
		if err == nil || !strings.Contains(err.Error(), "no longer matches") {
			t.Fatalf("err = %v", err)
		}
	})

	t.Run("reject", func(t *testing.T) {
		id3 := f.pending(t, f.alice, "R9")
		if err := f.svc.Reject(ctx, f.bob.EmployeeID, id3); err == nil {
			t.Fatal("bob rejected alice's request")
		}
		must(t, f.svc.Reject(ctx, f.alice.EmployeeID, id3))
		v, err := f.svc.ViewRequest(ctx, f.alice.EmployeeID, id3)
		must(t, err)
		if v.State != string(state.Rejected) || v.PublicKey != nil {
			t.Fatalf("view after reject = %+v", v)
		}
	})

	t.Run("submit_approval through the MCP gateway tool", func(t *testing.T) {
		id4 := f.pending(t, f.alice, "R10")
		v4, err := f.svc.ViewRequest(ctx, f.alice.EmployeeID, id4)
		must(t, err)
		cred := aliceKey.assert(t, v4.PublicKey, handle, assertOpts{})
		args, _ := json.Marshal(map[string]any{"execution_id": id4, "credential": json.RawMessage(cred)})
		res, err := f.gw.CallTool(ctx, f.server, f.alice, "submit_approval", args)
		must(t, err)
		m, _ := res.StructuredContent.(map[string]any)
		if res.IsError || m["status"] == nil {
			t.Fatalf("result = %+v", res)
		}
	})
}
