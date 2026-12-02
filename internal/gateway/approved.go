package gateway

import (
	"context"
	"errors"

	"mcp-gateway-service/internal/state"
	"mcp-gateway-service/internal/store"
)

// RunApproved sends a confirmed request (design §11). Just before sending, it
// checks that the tool is still registered, not denied and allowed for the
// agent; if not, the request is CANCELLED. Claiming the request moves it to
// EXECUTING, which only one gateway instance can do, and only before its
// start window ends. It never sends a request twice.
func (g *Gateway) RunApproved(ctx context.Context, executionID string) {
	e, err := g.Store.GetExecution(ctx, executionID)
	if err != nil || e.State != state.Approved {
		return
	}
	cancel := func(reason string) {
		if err := g.Store.Transition(ctx, e.ID, state.Approved, state.Cancelled, store.Audit{Event: "cancelled", Reason: reason}); err != nil &&
			!errors.Is(err, store.ErrConflict) {
			g.log().Error("cancel approved request", "execution_id", e.ID, "err", err)
		}
	}
	tool, err := g.Store.GetTool(ctx, e.ServerID, e.ToolName)
	if errors.Is(err, store.ErrNotFound) {
		cancel("tool_removed")
		return
	}
	if err != nil {
		g.log().Error("load tool", "execution_id", e.ID, "err", err)
		return
	}
	if tool.Setting == store.Deny || !tool.AgentAllowed(e.AgentID) {
		cancel("tool_denied_or_agent_not_allowed")
		return
	}
	srv, err := g.Store.GetServer(ctx, e.ServerID)
	if errors.Is(err, store.ErrNotFound) {
		cancel("server_removed")
		return
	}
	if err != nil {
		return
	}
	claimed, err := g.Store.ClaimForDispatch(ctx, e.ID)
	if err != nil {
		return // expired, or another instance claimed it
	}
	g.Dispatch(ctx, srv, tool, claimed, claimed.EmployeeID)
}
