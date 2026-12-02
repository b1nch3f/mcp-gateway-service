package upstream

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeServer behaves like a FastMCP Streamable HTTP server with sessions.
type fakeServer struct {
	sse        bool
	calls      atomic.Int32
	mu         sync.Mutex
	lastMeta   map[string]any
	lastArgs   string
	toolResult string
	toolDelay  time.Duration
}

func (f *fakeServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodDelete {
		w.WriteHeader(http.StatusOK)
		return
	}
	body, _ := io.ReadAll(r.Body)
	var req struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
		Params struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
			Meta      map[string]any  `json:"_meta"`
		} `json:"params"`
	}
	_ = json.Unmarshal(body, &req)

	if req.Method != "initialize" && r.Header.Get("Mcp-Session-Id") != "sess-1" {
		http.Error(w, "missing session", http.StatusBadRequest)
		return
	}
	var result string
	switch req.Method {
	case "initialize":
		w.Header().Set("Mcp-Session-Id", "sess-1")
		result = `{"protocolVersion":"2025-11-25","capabilities":{"tools":{}},"serverInfo":{"name":"fake","version":"1"}}`
	case "notifications/initialized":
		w.WriteHeader(http.StatusAccepted)
		return
	case "tools/call":
		f.calls.Add(1)
		f.mu.Lock()
		f.lastMeta, f.lastArgs = req.Params.Meta, string(req.Params.Arguments)
		f.mu.Unlock()
		if f.toolDelay > 0 {
			time.Sleep(f.toolDelay)
		}
		result = f.toolResult
	}
	msg := fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"result":%s}`, req.ID, result)
	if f.sse {
		w.Header().Set("Content-Type", "text/event-stream")
		// A progress notification first, then the response, split across data lines.
		fmt.Fprint(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{}}\n\n")
		fmt.Fprintf(w, "event: message\ndata: %s\n\n", msg)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	fmt.Fprint(w, msg)
}

func TestCallToolJSONAndSSE(t *testing.T) {
	for _, sse := range []bool{false, true} {
		t.Run(fmt.Sprintf("sse=%v", sse), func(t *testing.T) {
			f := &fakeServer{sse: sse, toolResult: `{"content":[{"type":"text","text":"ok"}],"structuredContent":{"status":"PROCESSING"}}`}
			srv := httptest.NewServer(f)
			defer srv.Close()

			c := New(srv.Client())
			res, err := c.CallTool(context.Background(), srv.URL, "reboot_device",
				json.RawMessage(`{"device_id":"R7"}`), map[string]any{"gateway/execution_id": "ex-1"})
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(res), `"PROCESSING"`) {
				t.Fatalf("result = %s", res)
			}
			if f.lastMeta["gateway/execution_id"] != "ex-1" || f.lastArgs != `{"device_id":"R7"}` {
				t.Fatalf("server saw meta=%v args=%s", f.lastMeta, f.lastArgs)
			}
		})
	}
}

func TestServerDownIsNotSent(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	url := srv.URL
	srv.Close() // nothing is listening now

	_, err := New(http.DefaultClient).CallTool(context.Background(), url, "reboot_device", nil, nil)
	if !errors.Is(err, ErrNotSent) {
		t.Fatalf("err = %v, want ErrNotSent", err)
	}
}

func TestTimeoutAfterSendIsUnclearAndNotRetried(t *testing.T) {
	f := &fakeServer{toolResult: `{"content":[]}`, toolDelay: 300 * time.Millisecond}
	srv := httptest.NewServer(f)
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	_, err := New(srv.Client()).CallTool(ctx, srv.URL, "reboot_device", nil, nil)
	if !errors.Is(err, ErrUnclear) {
		t.Fatalf("err = %v, want ErrUnclear", err)
	}
	time.Sleep(400 * time.Millisecond)
	if n := f.calls.Load(); n != 1 {
		t.Fatalf("tool was called %d times, want exactly 1", n)
	}
}

func TestToolErrorResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		switch req.Method {
		case "initialize":
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{}}`, req.ID)
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
		default:
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"error":{"code":-32602,"message":"unknown tool"}}`, req.ID)
		}
	}))
	defer srv.Close()
	_, err := New(srv.Client()).CallTool(context.Background(), srv.URL, "nope", nil, nil)
	if err == nil || !strings.Contains(err.Error(), "unknown tool") {
		t.Fatalf("err = %v", err)
	}
}
