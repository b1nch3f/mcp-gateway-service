// Package mcpserver is the MCP endpoint agents connect to (design §12).
//
// Each MCP server has its own endpoint, POST /mcp/{server}, so the server
// comes from the path and never from tool arguments. The gateway is
// stateless: it issues no MCP sessions and answers every request with a
// single JSON response.
//
// Only these methods are allowed: initialize, ping, tools/list, tools/call
// and the notifications/initialized and notifications/cancelled
// notifications. Everything else, including JSON-RPC batches, is refused.
package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"slices"

	"mcp-gateway-service/internal/auth"
	"mcp-gateway-service/internal/gateway"
	"mcp-gateway-service/internal/mcpproto"
	"mcp-gateway-service/internal/request"
)

// Verifier verifies bearer tokens. See package auth.
type Verifier interface {
	Verify(ctx context.Context, raw string) (auth.Identity, error)
}

// Handler serves the agent-facing MCP endpoint.
type Handler struct {
	Verifier Verifier
	Gateway  *gateway.Gateway
	Log      *slog.Logger
}

// Register adds the MCP routes to mux.
func (h *Handler) Register(mux *http.ServeMux) {
	mux.HandleFunc("POST /mcp/{server}", h.post)
	// No server-to-client stream and no sessions to delete.
	mux.HandleFunc("GET /mcp/{server}", methodNotAllowed)
	mux.HandleFunc("DELETE /mcp/{server}", methodNotAllowed)
}

func methodNotAllowed(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Allow", http.MethodPost)
	http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
}

func (h *Handler) log() *slog.Logger {
	if h.Log != nil {
		return h.Log
	}
	return slog.Default()
}

func (h *Handler) post(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	serverID := r.PathValue("server")

	token, err := auth.FromAuthorizationHeader(r.Header.Get("Authorization"))
	if err != nil {
		unauthorized(w)
		return
	}
	id, err := h.Verifier.Verify(ctx, token)
	if err != nil {
		h.log().Info("token refused", "err", err)
		unauthorized(w)
		return
	}

	if mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); mt != "application/json" {
		http.Error(w, "Content-Type must be application/json", http.StatusUnsupportedMediaType)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, request.MaxBytes+1))
	if err != nil {
		http.Error(w, "cannot read request", http.StatusBadRequest)
		return
	}
	if len(body) > request.MaxBytes {
		http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
		return
	}
	if t := bytes.TrimSpace(body); len(t) > 0 && t[0] == '[' {
		writeJSON(w, mcpproto.Response{JSONRPC: "2.0", ID: json.RawMessage("null"),
			Error: &mcpproto.Error{Code: mcpproto.CodeInvalidRequest, Message: "JSON-RPC batches are not supported"}})
		return
	}
	// Parse the whole message once with the same strict rules as arguments:
	// duplicate keys anywhere are refused, so there is only one reading.
	if _, err := request.ParseArguments(body); err != nil {
		writeJSON(w, mcpproto.Response{JSONRPC: "2.0", ID: json.RawMessage("null"),
			Error: &mcpproto.Error{Code: mcpproto.CodeParseError, Message: err.Error()}})
		return
	}
	var req mcpproto.Request
	if err := json.Unmarshal(body, &req); err != nil || req.JSONRPC != "2.0" || req.Method == "" {
		writeJSON(w, mcpproto.Response{JSONRPC: "2.0", ID: json.RawMessage("null"),
			Error: &mcpproto.Error{Code: mcpproto.CodeInvalidRequest, Message: "not a JSON-RPC 2.0 request"}})
		return
	}

	if req.IsNotification() {
		switch req.Method {
		case "notifications/initialized", "notifications/cancelled":
			w.WriteHeader(http.StatusAccepted)
		default:
			http.Error(w, "notification not supported", http.StatusBadRequest)
		}
		return
	}

	result, rpcErr := h.dispatch(ctx, serverID, id, req)
	resp := mcpproto.Response{JSONRPC: "2.0", ID: req.ID}
	if rpcErr != nil {
		resp.Error = rpcErr
	} else {
		resp.Result = result
	}
	writeJSON(w, resp)
}

func (h *Handler) dispatch(ctx context.Context, serverID string, id auth.Identity, req mcpproto.Request) (any, *mcpproto.Error) {
	switch req.Method {
	case "initialize":
		var p mcpproto.InitializeParams
		_ = json.Unmarshal(req.Params, &p)
		version := mcpproto.SupportedVersions[0]
		if slices.Contains(mcpproto.SupportedVersions, p.ProtocolVersion) {
			version = p.ProtocolVersion
		}
		return map[string]any{
			"protocolVersion": version,
			"capabilities":    map[string]any{"tools": map[string]any{"listChanged": false}},
			"serverInfo":      map[string]any{"name": "mcp-gateway", "version": "0.1.0"},
			"instructions": "Tools that need confirmation return PENDING_APPROVAL with an execution_id. " +
				"They have not run. Poll get_execution_result until the state is final.",
		}, nil

	case "ping":
		return map[string]any{}, nil

	case "tools/list":
		tools, err := h.Gateway.ListTools(ctx, serverID, id)
		if errors.Is(err, gateway.ErrUnknownServer) {
			return nil, &mcpproto.Error{Code: mcpproto.CodeInvalidParams, Message: "unknown MCP server"}
		}
		if err != nil {
			h.log().Error("tools/list", "server", serverID, "err", err)
			return nil, &mcpproto.Error{Code: mcpproto.CodeInternalError, Message: "internal error"}
		}
		return map[string]any{"tools": tools}, nil

	case "tools/call":
		var p mcpproto.CallToolParams
		if err := json.Unmarshal(req.Params, &p); err != nil || p.Name == "" {
			return nil, &mcpproto.Error{Code: mcpproto.CodeInvalidParams, Message: "tools/call needs a tool name"}
		}
		// p.Meta is deliberately ignored: the employee never sees it, so it is
		// never forwarded.
		res, err := h.Gateway.CallTool(ctx, serverID, id, p.Name, p.Arguments)
		if errors.Is(err, gateway.ErrUnknownServer) {
			return nil, &mcpproto.Error{Code: mcpproto.CodeInvalidParams, Message: "unknown MCP server"}
		}
		if err != nil {
			h.log().Error("tools/call", "server", serverID, "tool", p.Name, "err", err)
			return nil, &mcpproto.Error{Code: mcpproto.CodeInternalError, Message: "internal error"}
		}
		return res, nil

	default:
		return nil, &mcpproto.Error{Code: mcpproto.CodeMethodNotFound, Message: "method not supported by the MCP gateway"}
	}
}

func unauthorized(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Bearer realm="mcp-gateway"`)
	http.Error(w, "unauthorized", http.StatusUnauthorized)
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(v); err != nil {
		slog.Default().Error("write response", "err", err)
	}
}
