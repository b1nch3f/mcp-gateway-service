package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"mcp-gateway-service/internal/mcpproto"
	"mcp-gateway-service/internal/pii"
	"mcp-gateway-service/internal/request"
	"mcp-gateway-service/internal/state"
	"mcp-gateway-service/internal/store"
)

// Dispatch sends a request that is already EXECUTING to its MCP server,
// exactly once, and records the outcome. It returns the new state and the
// stored (redacted) result.
//
// approverID is set for confirmed requests and passed to the MCP server in
// the gateway's own _meta field.
func (g *Gateway) Dispatch(ctx context.Context, srv *store.Server, tool *store.Tool, exec *store.Execution, approverID string) (state.State, json.RawMessage) {
	args, err := request.EnvelopeArguments(exec.Request)
	if err != nil {
		return g.record(ctx, exec.ID, state.Failed, nil, "stored request is unreadable: "+err.Error())
	}
	meta := map[string]any{mcpproto.MetaExecutionID: exec.ID}
	if approverID != "" {
		meta[mcpproto.MetaApproverID] = approverID
	}

	timeout := g.CallTimeout
	if timeout == 0 {
		timeout = 30 * time.Second
	}
	callCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	raw, err := g.Upstream.CallTool(callCtx, srv.URL, tool.Name, args, meta)
	if err != nil {
		if g.IsUnsent != nil && g.IsUnsent(err) {
			return g.record(ctx, exec.ID, state.Failed, nil, "not sent: "+err.Error())
		}
		return g.record(ctx, exec.ID, state.Unknown, nil, err.Error())
	}

	outcome := classify(raw)
	result := raw
	if !tool.AllowPIIInResults {
		result = redact(raw)
	}
	return g.record(ctx, exec.ID, outcome, result, "")
}

func (g *Gateway) record(ctx context.Context, id string, to state.State, result json.RawMessage, errText string) (state.State, json.RawMessage) {
	// Record even if the caller's context was cancelled: the call happened.
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	if err := g.Store.RecordOutcome(rctx, id, state.Executing, to, result, errText); err != nil {
		g.log().Error("record outcome", "execution_id", id, "to", to, "err", err)
		if !errors.Is(err, store.ErrConflict) {
			// Left EXECUTING; the sweeper will mark it UNKNOWN. Never resend.
			return state.Unknown, result
		}
	}
	return to, result
}

// classify reads BFA's common reply shape (design §12.1): structuredContent
// carries status SUCCEEDED, FAILED, PROCESSING or UNKNOWN. A tool error is
// FAILED. A reply without a status is SUCCEEDED.
func classify(raw json.RawMessage) state.State {
	var r struct {
		IsError           bool `json:"isError"`
		StructuredContent struct {
			Status string `json:"status"`
		} `json:"structuredContent"`
	}
	if err := json.Unmarshal(raw, &r); err != nil {
		return state.Unknown
	}
	if r.IsError {
		return state.Failed
	}
	switch strings.ToUpper(r.StructuredContent.Status) {
	case "PROCESSING", "ACCEPTED", "IN_PROGRESS":
		return state.Processing
	case "FAILED":
		return state.Failed
	case "UNKNOWN":
		return state.Unknown
	default:
		return state.Succeeded
	}
}

// redact removes personal data from every string in a result.
func redact(raw json.RawMessage) json.RawMessage {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return raw
	}
	clean, findings := pii.Redact(v, pii.NoExemptions)
	if len(findings) == 0 {
		return raw
	}
	out, err := json.Marshal(clean)
	if err != nil {
		return raw
	}
	return out
}
