package mcpserver

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"

	"mcp-gateway-service/internal/auth"
	"mcp-gateway-service/internal/gateway"
	"mcp-gateway-service/internal/store"
	"mcp-gateway-service/internal/upstream"
)

// fakeVerifier maps test tokens to identities.
type fakeVerifier map[string]auth.Identity

func (f fakeVerifier) Verify(_ context.Context, raw string) (auth.Identity, error) {
	if id, ok := f[raw]; ok {
		return id, nil
	}
	return auth.Identity{}, auth.ErrInvalidToken
}

// fakeMCP records every tools/call it receives and answers per tool.
type fakeMCP struct {
	mu    sync.Mutex
	calls []map[string]any
}

func (f *fakeMCP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodDelete {
		return
	}
	var req struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
		Params map[string]any  `json:"params"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	w.Header().Set("Content-Type", "application/json")
	switch req.Method {
	case "initialize":
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2025-11-25","capabilities":{}}}`, req.ID)
	case "notifications/initialized":
		w.WriteHeader(http.StatusAccepted)
	case "tools/call":
		f.mu.Lock()
		f.calls = append(f.calls, req.Params)
		f.mu.Unlock()
		var result string
		switch req.Params["name"] {
		case "get_device":
			result = `{"content":[{"type":"text","text":"R7 is online. Owner contact: jane.doe@example.com"}],"structuredContent":{"status":"SUCCEEDED","device_id":"R7","owner_email":"jane.doe@example.com"}}`
		default:
			result = `{"content":[{"type":"text","text":"ok"}]}`
		}
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":%s}`, req.ID, result)
	}
}

func (f *fakeMCP) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

type env struct {
	t       *testing.T
	url     string
	server  string
	mcp     *fakeMCP
	store   *store.Store
	alice   string
	pending string
}

func rid(p string) string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return p + hex.EncodeToString(b)
}

func setup(t *testing.T) *env {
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

	mcp := &fakeMCP{}
	mcpSrv := httptest.NewServer(mcp)
	t.Cleanup(mcpSrv.Close)

	server := rid("devices-")
	alice := rid("alice-")
	must(t, st.UpsertServer(ctx, "rick", store.Server{ID: server, URL: mcpSrv.URL}))
	schema := json.RawMessage(`{"type":"object","properties":{"device_id":{"type":"string","pattern":"^R[0-9]+$"}},"required":["device_id"],"additionalProperties":false}`)
	free := json.RawMessage(`{"type":"object","properties":{"note":{"type":"string"}},"additionalProperties":false}`)
	for _, tool := range []store.Tool{
		{ServerID: server, Name: "reboot_device", Description: "Reboot a router", InputSchema: schema,
			Setting: store.RequireApproval, AllowedAgents: []string{"agent-backend"}},
		{ServerID: server, Name: "get_device", Description: "Read a router", InputSchema: schema,
			Setting: store.Allow, AllowedAgents: []string{"agent-backend", "background-agent"}},
		{ServerID: server, Name: "add_note", Description: "Add a note", InputSchema: free,
			Setting: store.Allow, AllowedAgents: []string{"agent-backend"}},
		{ServerID: server, Name: "factory_reset", Description: "Erase a router", InputSchema: schema,
			Setting: store.Deny, AllowedAgents: []string{"agent-backend"}},
	} {
		must(t, st.UpsertTool(ctx, "rick", tool))
	}
	must(t, st.UpsertPerson(ctx, "uma", store.Person{ID: alice, DisplayName: "Alice", Role: store.RoleEmployee, Active: true}))

	gw := &gateway.Gateway{
		Store:    st,
		Upstream: upstream.New(mcpSrv.Client()),
		IsUnsent: func(err error) bool { return errors.Is(err, upstream.ErrNotSent) },
	}
	h := &Handler{Gateway: gw, Verifier: fakeVerifier{
		"alice-chat": {AgentID: "agent-backend", EmployeeID: alice, Username: "alice"},
		"background": {AgentID: "background-agent"},
		"other":      {AgentID: "other-agent", EmployeeID: alice},
	}}
	mux := http.NewServeMux()
	h.Register(mux)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return &env{t: t, url: srv.URL + "/mcp/" + server, server: server, mcp: mcp, store: st, alice: alice}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

type rpcResp struct {
	Result struct {
		Tools []struct {
			Name string `json:"name"`
		} `json:"tools"`
		Content []struct {
			Text string `json:"text"`
		} `json:"content"`
		StructuredContent map[string]any `json:"structuredContent"`
		IsError           bool           `json:"isError"`
		ProtocolVersion   string         `json:"protocolVersion"`
	} `json:"result"`
	Error *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func (e *env) post(token, body string) (int, rpcResp) {
	e.t.Helper()
	req, _ := http.NewRequest(http.MethodPost, e.url, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var r rpcResp
	_ = json.Unmarshal(raw, &r)
	return resp.StatusCode, r
}

func (e *env) call(token, tool, args string) rpcResp {
	e.t.Helper()
	_, r := e.post(token, fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":%q,"arguments":%s}}`, tool, args))
	return r
}

func toolNames(r rpcResp) []string {
	var n []string
	for _, t := range r.Result.Tools {
		n = append(n, t.Name)
	}
	return n
}

func TestEndpoint(t *testing.T) {
	e := setup(t)

	t.Run("no token", func(t *testing.T) {
		if code, _ := e.post("", `{"jsonrpc":"2.0","id":1,"method":"ping"}`); code != http.StatusUnauthorized {
			t.Fatalf("code = %d", code)
		}
		if code, _ := e.post("forged", `{"jsonrpc":"2.0","id":1,"method":"ping"}`); code != http.StatusUnauthorized {
			t.Fatalf("forged token code = %d", code)
		}
	})

	t.Run("initialize", func(t *testing.T) {
		_, r := e.post("alice-chat", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}`)
		if r.Result.ProtocolVersion != "2025-06-18" {
			t.Fatalf("version = %q", r.Result.ProtocolVersion)
		}
	})

	t.Run("tools/list per agent", func(t *testing.T) {
		_, r := e.post("alice-chat", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
		got := strings.Join(toolNames(r), ",")
		if got != "add_note,get_device,reboot_device,get_execution_result,submit_approval" {
			t.Fatalf("chat agent sees %s", got)
		}
		_, r = e.post("background", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
		if got := strings.Join(toolNames(r), ","); got != "get_device,get_execution_result" {
			t.Fatalf("background agent sees %s", got)
		}
	})

	t.Run("allowed call runs once and redacts the result", func(t *testing.T) {
		before := e.mcp.callCount()
		r := e.call("background", "get_device", `{"device_id":"R7"}`)
		if r.Result.IsError || e.mcp.callCount() != before+1 {
			t.Fatalf("result = %+v, calls = %d", r.Result, e.mcp.callCount()-before)
		}
		text := r.Result.Content[0].Text
		if strings.Contains(text, "jane.doe@example.com") || !strings.Contains(text, "[REDACTED:email]") {
			t.Fatalf("text not redacted: %q", text)
		}
		if r.Result.StructuredContent["owner_email"] != "[REDACTED:email]" {
			t.Fatalf("structured not redacted: %v", r.Result.StructuredContent)
		}
		last := e.mcp.calls[len(e.mcp.calls)-1]
		meta, _ := last["_meta"].(map[string]any)
		if id, _ := meta["gateway/execution_id"].(string); !strings.HasPrefix(id, "ex-") {
			t.Fatalf("MCP server did not get the correlation ID: %v", last)
		}
	})

	t.Run("agent _meta is never forwarded", func(t *testing.T) {
		_, r := e.post("background", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_device","arguments":{"device_id":"R7"},"_meta":{"gateway/approver_id":"forged-approver"}}}`)
		if r.Result.IsError {
			t.Fatal(r.Result.Content)
		}
		last := e.mcp.calls[len(e.mcp.calls)-1]
		meta, _ := last["_meta"].(map[string]any)
		if _, forged := meta["gateway/approver_id"]; forged {
			t.Fatalf("agent's _meta reached the MCP server: %v", meta)
		}
	})

	t.Run("approval-required call is stored, not run", func(t *testing.T) {
		before := e.mcp.callCount()
		r := e.call("alice-chat", "reboot_device", `{"device_id":"R7"}`)
		if r.Result.IsError || r.Result.StructuredContent["status"] != "PENDING" {
			t.Fatalf("result = %+v", r.Result)
		}
		if e.mcp.callCount() != before {
			t.Fatal("a pending request reached the MCP server")
		}
		e.pending = r.Result.StructuredContent["execution_id"].(string)
		ex, err := e.store.GetExecution(context.Background(), e.pending)
		if err != nil || string(ex.Request) != `{"server_id":"`+e.server+`","tool_name":"reboot_device","arguments":{"device_id":"R7"}}` {
			t.Fatalf("stored request = %s, err = %v", ex.Request, err)
		}
	})

	t.Run("result is visible only to its agent and employee", func(t *testing.T) {
		args := fmt.Sprintf(`{"execution_id":%q}`, e.pending)
		if r := e.call("alice-chat", "get_execution_result", args); r.Result.StructuredContent["status"] != "PENDING" {
			t.Fatalf("owner sees %+v", r.Result)
		}
		for _, tok := range []string{"background", "other"} {
			if r := e.call(tok, "get_execution_result", args); r.Result.StructuredContent["status"] != "NOT_FOUND" {
				t.Fatalf("%s sees %+v", tok, r.Result)
			}
		}
	})

	t.Run("submit_approval without passkey support refuses", func(t *testing.T) {
		r := e.call("alice-chat", "submit_approval", fmt.Sprintf(`{"execution_id":%q,"credential":{}}`, e.pending))
		if !r.Result.IsError {
			t.Fatalf("result = %+v", r.Result)
		}
		ex, _ := e.store.GetExecution(context.Background(), e.pending)
		if ex.State != "PENDING" {
			t.Fatalf("state = %s", ex.State)
		}
	})

	refused := map[string]struct{ token, tool, args, want string }{
		"background agent cannot use approval tools": {"background", "reboot_device", `{"device_id":"R7"}`, "not available"},
		"denied tool":                     {"alice-chat", "factory_reset", `{"device_id":"R7"}`, "not available"},
		"unregistered tool":               {"alice-chat", "rm_rf", `{}`, "not available"},
		"agent not allowed":               {"other", "get_device", `{"device_id":"R7"}`, "not available"},
		"schema mismatch":                 {"alice-chat", "reboot_device", `{"device_id":"R7; reboot all"}`, "schema"},
		"extra field":                     {"alice-chat", "reboot_device", `{"device_id":"R7","force":true}`, "schema"},
		"personal data in arguments":      {"alice-chat", "add_note", `{"note":"call jane on +91 98765 43210"}`, "personal data"},
		"duplicate keys":                  {"alice-chat", "reboot_device", `{"device_id":"R7","device_id":"R9"}`, ""},
	}
	for name, c := range refused {
		t.Run(name, func(t *testing.T) {
			before := e.mcp.callCount()
			r := e.call(c.token, c.tool, c.args)
			refusedOK := r.Result.IsError || r.Error != nil
			if !refusedOK {
				t.Fatalf("not refused: %+v", r)
			}
			msg := r.Result.Content
			if c.want != "" && (len(msg) == 0 || !strings.Contains(msg[0].Text, c.want)) {
				t.Fatalf("message = %+v, want it to mention %q", msg, c.want)
			}
			if e.mcp.callCount() != before {
				t.Fatal("a refused call reached the MCP server")
			}
		})
	}

	t.Run("personal data value is never stored or audited", func(t *testing.T) {
		var a, b int
		_ = e.store.Pool().QueryRow(context.Background(), `SELECT count(*) FROM audit_events WHERE details::text LIKE '%98765%'`).Scan(&a)
		_ = e.store.Pool().QueryRow(context.Background(), `SELECT count(*) FROM executions WHERE convert_from(request, 'UTF8') LIKE '%98765%'`).Scan(&b)
		if a != 0 || b != 0 {
			t.Fatalf("personal data stored: audit=%d executions=%d", a, b)
		}
	})

	t.Run("protocol refusals", func(t *testing.T) {
		if _, r := e.post("alice-chat", `[{"jsonrpc":"2.0","id":1,"method":"ping"}]`); r.Error == nil {
			t.Fatal("batch accepted")
		}
		if _, r := e.post("alice-chat", `{"jsonrpc":"2.0","id":1,"method":"resources/list"}`); r.Error == nil || r.Error.Code != -32601 {
			t.Fatalf("resources/list = %+v", r.Error)
		}
		if _, r := e.post("alice-chat", `{"jsonrpc":"2.0","id":1,"method":"ping","method":"tools/list"}`); r.Error == nil {
			t.Fatal("duplicate method key accepted")
		}
		req, _ := http.NewRequest(http.MethodGet, e.url, nil)
		req.Header.Set("Authorization", "Bearer alice-chat")
		if resp, _ := http.DefaultClient.Do(req); resp.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("GET status = %d", resp.StatusCode)
		}
		big := `{"jsonrpc":"2.0","id":1,"method":"ping","params":{"x":"` + strings.Repeat("a", 70000) + `"}}`
		if code, _ := e.post("alice-chat", big); code != http.StatusRequestEntityTooLarge {
			t.Fatalf("oversized status = %d", code)
		}
	})

	t.Run("unknown server", func(t *testing.T) {
		u := e.url
		e.url = strings.TrimSuffix(e.url, e.server) + "no-such-server"
		defer func() { e.url = u }()
		_, r := e.post("alice-chat", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
		if r.Error == nil {
			t.Fatal("unknown server accepted")
		}
	})
}
