package gateway

import (
	"context"
	"encoding/json"
	"time"

	"mcp-gateway-service/internal/state"
)

// StatusTool is the read-only tool each MCP server provides for long-running
// actions (design §12.1). It is registered but never exposed to agents.
const StatusTool = "get_operation_status"

// TrackProcessing checks one PROCESSING request with its MCP server's status
// tool and records the outcome when BFA reports one. If the request has been
// PROCESSING for longer than maxAge without an outcome, it becomes UNKNOWN.
func (g *Gateway) TrackProcessing(ctx context.Context, executionID string, maxAge time.Duration) {
	e, err := g.Store.GetExecution(ctx, executionID)
	if err != nil || e.State != state.Processing {
		return
	}
	giveUp := func(reason string) {
		_ = g.Store.RecordOutcome(ctx, e.ID, state.Processing, state.Unknown, nil, reason)
	}
	srv, err := g.Store.GetServer(ctx, e.ServerID)
	if err != nil {
		giveUp("server no longer registered")
		return
	}
	args, _ := json.Marshal(map[string]string{"correlation_id": e.ID})
	callCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	raw, err := g.Upstream.CallTool(callCtx, srv.URL, StatusTool, args, nil)
	if err != nil {
		if time.Since(e.CreatedAt) > maxAge {
			giveUp("status unavailable past the time limit: " + err.Error())
		}
		return
	}
	outcome := classify(raw)
	if outcome == state.Processing {
		if time.Since(e.CreatedAt) > maxAge {
			giveUp("no outcome within the time limit")
			return
		}
		_ = g.Store.TouchProcessing(ctx, e.ID)
		return
	}
	result := raw
	if tool, err := g.Store.GetTool(ctx, e.ServerID, e.ToolName); err != nil || !tool.AllowPIIInResults {
		result = redact(raw)
	}
	if err := g.Store.RecordOutcome(ctx, e.ID, state.Processing, outcome, result, ""); err != nil {
		g.log().Error("record tracked outcome", "execution_id", e.ID, "err", err)
	}
}
