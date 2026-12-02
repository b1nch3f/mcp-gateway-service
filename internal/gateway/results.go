package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"mcp-gateway-service/internal/auth"
	"mcp-gateway-service/internal/mcpproto"
	"mcp-gateway-service/internal/state"
	"mcp-gateway-service/internal/store"
)

const notFound = "No request with this execution_id was found for you."

type executionArgs struct {
	ExecutionID string          `json:"execution_id"`
	Credential  json.RawMessage `json:"credential"`
}

func parseExecutionArgs(raw json.RawMessage) (executionArgs, error) {
	var a executionArgs
	dec := json.NewDecoder(bytesReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&a); err != nil {
		return a, err
	}
	if !validExecutionID(a.ExecutionID) {
		return a, errors.New("execution_id is not valid")
	}
	return a, nil
}

func validExecutionID(s string) bool {
	if len(s) != 35 || s[:3] != "ex-" {
		return false
	}
	for _, c := range s[3:] {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// ownExecution returns the request only if it belongs to this agent and
// employee. Otherwise it reports not found, without saying whether it exists.
func (g *Gateway) ownExecution(ctx context.Context, id auth.Identity, executionID string) (*store.Execution, error) {
	e, err := g.Store.GetExecution(ctx, executionID)
	if err != nil {
		return nil, err
	}
	if e.AgentID != id.AgentID || e.EmployeeID != id.EmployeeID {
		return nil, store.ErrNotFound
	}
	return e, nil
}

func (g *Gateway) getExecutionResult(ctx context.Context, id auth.Identity, raw json.RawMessage) (*mcpproto.CallToolResult, error) {
	a, err := parseExecutionArgs(raw)
	if err != nil {
		return mcpproto.TextResult("Invalid arguments: "+err.Error(), nil, true), nil
	}
	e, err := g.ownExecution(ctx, id, a.ExecutionID)
	if errors.Is(err, store.ErrNotFound) {
		return mcpproto.TextResult(notFound, map[string]any{"status": "NOT_FOUND"}, true), nil
	}
	if err != nil {
		return nil, err
	}
	return describe(e, g.pollInterval(ctx, e)), nil
}

func (g *Gateway) pollInterval(ctx context.Context, e *store.Execution) int {
	if t, err := g.Store.GetTool(ctx, e.ServerID, e.ToolName); err == nil {
		return t.PollIntervalSeconds
	}
	return 5
}

// describe reports a request's state to the agent.
func describe(e *store.Execution, poll int) *mcpproto.CallToolResult {
	st := e.State
	// A pending request past its deadline is expired even before the sweeper
	// records it.
	if st == state.Pending && time.Now().After(e.ExpiresAt) {
		st = state.Expired
	}
	structured := map[string]any{"execution_id": e.ID, "status": string(st)}
	if !st.Terminal() {
		structured["poll_after_seconds"] = poll
	}
	if len(e.Result) > 0 {
		var r any
		if json.Unmarshal(e.Result, &r) == nil {
			structured["result"] = r
		}
	}
	if e.ResultError != "" {
		structured["error"] = e.ResultError
	}

	var text string
	switch st {
	case state.Pending:
		text = fmt.Sprintf("PENDING_APPROVAL: not run yet; waiting for the employee's confirmation. Check again in %d seconds.", poll)
	case state.Approved, state.Executing:
		text = fmt.Sprintf("%s: confirmed and starting. Check again in %d seconds.", st, poll)
	case state.Processing:
		text = fmt.Sprintf("PROCESSING: started but not finished. Check again in %d seconds.", poll)
	case state.Succeeded:
		text = "SUCCEEDED."
	case state.Failed:
		text = "FAILED. The action reported an error; this does not prove nothing changed."
	case state.Unknown:
		text = "UNKNOWN: it is not clear whether the action ran. It will not be retried. A person will check it."
	case state.Rejected:
		text = "REJECTED by the employee. It will not run."
	case state.Expired:
		text = "EXPIRED: it was not confirmed in time and will not run. A new request needs a new confirmation."
	case state.Cancelled:
		text = "CANCELLED. It will not run."
	default:
		text = string(st)
	}
	isError := st == state.Failed || st == state.Unknown || st == state.Rejected || st == state.Expired || st == state.Cancelled
	return mcpproto.TextResult(text, structured, isError)
}

func (g *Gateway) submitApproval(ctx context.Context, id auth.Identity, raw json.RawMessage) (*mcpproto.CallToolResult, error) {
	a, err := parseExecutionArgs(raw)
	if err != nil {
		return mcpproto.TextResult("Invalid arguments: "+err.Error(), nil, true), nil
	}
	if len(a.Credential) == 0 {
		return mcpproto.TextResult("Invalid arguments: credential is required.", nil, true), nil
	}
	if !id.HasEmployee() {
		return mcpproto.TextResult(notFound, map[string]any{"status": "NOT_FOUND"}, true), nil
	}
	if _, err := g.ownExecution(ctx, id, a.ExecutionID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return mcpproto.TextResult(notFound, map[string]any{"status": "NOT_FOUND"}, true), nil
		}
		return nil, err
	}
	if g.Approver == nil {
		return mcpproto.TextResult("Passkey confirmation is not configured on this gateway.", nil, true), nil
	}
	e, err := g.Approver.SubmitApproval(ctx, id, a.ExecutionID, a.Credential)
	if err != nil {
		return mcpproto.TextResult("The confirmation was not accepted: "+err.Error()+
			". Nothing was approved. The employee can try again until the request expires.", nil, true), nil
	}
	return describe(e, g.pollInterval(ctx, e)), nil
}

func bytesReader(b []byte) *bytes.Reader { return bytes.NewReader(b) }
