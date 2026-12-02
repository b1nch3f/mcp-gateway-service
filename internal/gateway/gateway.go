// Package gateway decides what happens to each tool call (design §8–§12).
//
//	not registered / DENY / agent not allowed -> refused
//	ALLOW            -> checked, recorded and sent once
//	REQUIRE_APPROVAL -> checked and stored as PENDING; the agent gets an ID
//
// Every call is checked against the tool's saved schema and for personal
// data before anything is stored.
package gateway

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"mcp-gateway-service/internal/auth"
	"mcp-gateway-service/internal/mcpproto"
	"mcp-gateway-service/internal/pii"
	"mcp-gateway-service/internal/request"
	"mcp-gateway-service/internal/state"
	"mcp-gateway-service/internal/store"
)

// Upstream calls a tool on an MCP server. See package upstream.
type Upstream interface {
	CallTool(ctx context.Context, url, name string, args json.RawMessage, meta map[string]any) (json.RawMessage, error)
}

// Approver verifies a passkey confirmation sent through submit_approval.
// It is provided by the confirmation package.
type Approver interface {
	SubmitApproval(ctx context.Context, id auth.Identity, executionID string, credential json.RawMessage) (*store.Execution, error)
}

// Gateway holds the decision logic.
type Gateway struct {
	Store    *store.Store
	Upstream Upstream
	Approver Approver // nil until passkey confirmation is configured
	// IsUnsent reports whether an upstream error means the request certainly
	// did not reach the server.
	IsUnsent    func(error) bool
	CallTimeout time.Duration
	Log         *slog.Logger

	schemas sync.Map // schemaKey -> *jsonschema.Schema
}

// Gateway tool names (design §12).
const (
	ToolGetExecutionResult = "get_execution_result"
	ToolSubmitApproval     = "submit_approval"
)

var (
	executionIDSchema = `{"type":"string","pattern":"^ex-[0-9a-f]{32}$"}`

	getResultTool = mcpproto.Tool{
		Name: ToolGetExecutionResult,
		Description: "Get the current state and result of a request made through the MCP gateway, using the " +
			"execution_id it returned. Call it again after the suggested number of seconds until the state is final.",
		InputSchema: json.RawMessage(`{"type":"object","properties":{"execution_id":` + executionIDSchema +
			`},"required":["execution_id"],"additionalProperties":false}`),
	}
	submitApprovalTool = mcpproto.Tool{
		Name: ToolSubmitApproval,
		Description: "Pass on an employee's passkey confirmation from the chat UI for a pending request. " +
			"The credential must be passed exactly as received from the chat UI.",
		InputSchema: json.RawMessage(`{"type":"object","properties":{"execution_id":` + executionIDSchema +
			`,"credential":{"type":"object"}},"required":["execution_id","credential"],"additionalProperties":false}`),
	}
)

// ErrUnknownServer means the MCP server is not registered.
var ErrUnknownServer = errors.New("unknown MCP server")

func (g *Gateway) log() *slog.Logger {
	if g.Log != nil {
		return g.Log
	}
	return slog.Default()
}

// ListTools returns the tools an agent may see on a server, plus the
// gateway's own tools.
func (g *Gateway) ListTools(ctx context.Context, serverID string, id auth.Identity) ([]mcpproto.Tool, error) {
	if _, err := g.Store.GetServer(ctx, serverID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, ErrUnknownServer
		}
		return nil, err
	}
	tools, err := g.Store.ListVisibleTools(ctx, serverID, id.AgentID)
	if err != nil {
		return nil, err
	}
	out := make([]mcpproto.Tool, 0, len(tools)+2)
	needsApproval := false
	for _, t := range tools {
		// Never list a tool's output schema: a pending reply would not match it.
		out = append(out, mcpproto.Tool{Name: t.Name, Description: t.Description, InputSchema: t.InputSchema})
		if t.Setting == store.RequireApproval {
			needsApproval = true
		}
	}
	out = append(out, getResultTool)
	if needsApproval && id.HasEmployee() {
		out = append(out, submitApprovalTool)
	}
	return out, nil
}

// refused returns a tool error the agent sees, and audits why.
func (g *Gateway) refused(ctx context.Context, serverID, tool string, id auth.Identity, reason, message string, detail map[string]any) *mcpproto.CallToolResult {
	if err := g.Store.AuditCall(ctx, store.CallAudit{
		Event: "denied", AgentID: id.AgentID, PersonID: id.EmployeeID, ServerID: serverID, ToolName: tool,
		Reason: reason, Detail: detail,
	}); err != nil {
		g.log().Error("audit denied call", "err", err)
	}
	return mcpproto.TextResult(message, map[string]any{"status": "DENIED", "reason": reason}, true)
}

const notAvailable = "This tool is not available to you through the MCP gateway."

// CallTool handles tools/call.
func (g *Gateway) CallTool(ctx context.Context, serverID string, id auth.Identity, name string, rawArgs json.RawMessage) (*mcpproto.CallToolResult, error) {
	if len(bytes.TrimSpace(rawArgs)) == 0 {
		rawArgs = json.RawMessage(`{}`)
	}
	switch name {
	case ToolGetExecutionResult:
		return g.getExecutionResult(ctx, id, rawArgs)
	case ToolSubmitApproval:
		return g.submitApproval(ctx, id, rawArgs)
	}

	srv, err := g.Store.GetServer(ctx, serverID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, ErrUnknownServer
	}
	if err != nil {
		return nil, err
	}
	tool, err := g.Store.GetTool(ctx, serverID, name)
	if errors.Is(err, store.ErrNotFound) {
		return g.refused(ctx, serverID, name, id, "not_registered", notAvailable, nil), nil
	}
	if err != nil {
		return nil, err
	}
	if tool.Setting == store.Deny {
		return g.refused(ctx, serverID, name, id, "denied_by_setting", notAvailable, nil), nil
	}
	if !tool.AgentAllowed(id.AgentID) {
		return g.refused(ctx, serverID, name, id, "agent_not_allowed", notAvailable, nil), nil
	}

	args, err := request.ParseArguments(rawArgs)
	if err != nil {
		return g.refused(ctx, serverID, name, id, "invalid_arguments", "Invalid arguments: "+err.Error(), nil), nil
	}
	if err := g.validateSchema(tool, args); err != nil {
		return g.refused(ctx, serverID, name, id, "schema_mismatch", "Arguments do not match the tool's schema: "+err.Error(), nil), nil
	}
	if findings := pii.Scan(args, exempter(tool)); len(findings) > 0 {
		where := make([]string, 0, len(findings))
		detail := make([]map[string]string, 0, len(findings))
		for _, f := range findings {
			where = append(where, fmt.Sprintf("%s at %s", f.Kind, f.Path))
			detail = append(detail, map[string]string{"kind": string(f.Kind), "path": f.Path})
		}
		return g.refused(ctx, serverID, name, id, "personal_data",
			"The arguments contain personal data ("+strings.Join(where, ", ")+"). Use identifiers such as an order or device ID instead.",
			map[string]any{"findings": detail}), nil
	}

	exec := &store.Execution{
		ID:         newExecutionID(),
		ServerID:   serverID,
		ToolName:   name,
		AgentID:    id.AgentID,
		EmployeeID: id.EmployeeID,
		Request:    request.Envelope(serverID, name, rawArgs),
	}

	switch tool.Setting {
	case store.Allow:
		return g.runAllowed(ctx, srv, tool, exec)
	case store.RequireApproval:
		return g.storePending(ctx, serverID, id, tool, exec)
	default:
		return g.refused(ctx, serverID, name, id, "unknown_setting", notAvailable, nil), nil
	}
}

func (g *Gateway) storePending(ctx context.Context, serverID string, id auth.Identity, tool *store.Tool, exec *store.Execution) (*mcpproto.CallToolResult, error) {
	if !id.HasEmployee() {
		return g.refused(ctx, serverID, tool.Name, id, "no_employee",
			"This tool needs confirmation by the employee who asked for it, so it cannot be used without an employee's token.", nil), nil
	}
	person, err := g.Store.GetPerson(ctx, id.EmployeeID)
	if errors.Is(err, store.ErrNotFound) || (err == nil && (!person.Active || person.Role != store.RoleEmployee)) {
		return g.refused(ctx, serverID, tool.Name, id, "employee_cannot_confirm",
			"This employee is not set up to confirm requests. Ask a user admin to enrol them.", nil), nil
	}
	if err != nil {
		return nil, err
	}

	exec.State = state.Pending
	exec.ExpiresAt = time.Now().Add(tool.Expiry())
	if err := g.Store.CreateExecution(ctx, exec, store.Audit{Event: "pending"}); err != nil {
		return nil, err
	}
	return pendingResult(exec, tool), nil
}

func pendingResult(exec *store.Execution, tool *store.Tool) *mcpproto.CallToolResult {
	text := fmt.Sprintf("PENDING_APPROVAL: this action has NOT run. It needs the employee's confirmation in the chat UI. "+
		"execution_id=%s. It expires at %s. Check again with get_execution_result in %d seconds.",
		exec.ID, exec.ExpiresAt.UTC().Format(time.RFC3339), tool.PollIntervalSeconds)
	return mcpproto.TextResult(text, map[string]any{
		"status":             string(state.Pending),
		"execution_id":       exec.ID,
		"expires_at":         exec.ExpiresAt.UTC().Format(time.RFC3339),
		"poll_after_seconds": tool.PollIntervalSeconds,
	}, false)
}

func (g *Gateway) runAllowed(ctx context.Context, srv *store.Server, tool *store.Tool, exec *store.Execution) (*mcpproto.CallToolResult, error) {
	exec.State = state.Executing
	exec.ExpiresAt = time.Now()
	if err := g.Store.CreateExecution(ctx, exec, store.Audit{Event: "allowed"}); err != nil {
		return nil, err
	}
	outcome, result := g.Dispatch(ctx, srv, tool, exec, "")
	switch outcome {
	case state.Succeeded:
		// Pass the (redacted) upstream result through as the tool result.
		return rawResult(result), nil
	case state.Processing:
		return mcpproto.TextResult(fmt.Sprintf("PROCESSING: the action has started but not finished. execution_id=%s. "+
			"Check again with get_execution_result in %d seconds.", exec.ID, tool.PollIntervalSeconds),
			map[string]any{"status": string(state.Processing), "execution_id": exec.ID, "poll_after_seconds": tool.PollIntervalSeconds},
			false), nil
	case state.Failed:
		return withStatus(result, exec.ID, state.Failed), nil
	default:
		return mcpproto.TextResult(fmt.Sprintf("UNKNOWN: it is not clear whether the action ran. It will not be retried. "+
			"A person will check it. execution_id=%s.", exec.ID),
			map[string]any{"status": string(state.Unknown), "execution_id": exec.ID}, true), nil
	}
}

// rawResult turns an upstream result object into the agent's tool result.
func rawResult(b json.RawMessage) *mcpproto.CallToolResult {
	var res mcpproto.CallToolResult
	if err := json.Unmarshal(b, &res); err != nil || res.Content == nil {
		return mcpproto.TextResult(string(b), nil, false)
	}
	var full map[string]any
	_ = json.Unmarshal(b, &full)
	res.StructuredContent = full["structuredContent"]
	return &res
}

func withStatus(result json.RawMessage, executionID string, st state.State) *mcpproto.CallToolResult {
	res := rawResult(result)
	if res.Content == nil {
		res = mcpproto.TextResult(string(st), nil, true)
	}
	res.IsError = true
	res.Content = append(res.Content, mcpproto.Content{Type: "text", Text: fmt.Sprintf("%s. execution_id=%s.", st, executionID)})
	return res
}

func exempter(tool *store.Tool) pii.Exempt {
	return func(field string, kind pii.Kind) bool { return tool.Exempt(field, string(kind)) }
}

type schemaKey struct {
	server, tool string
	updated      time.Time
}

func (g *Gateway) validateSchema(tool *store.Tool, args map[string]any) error {
	key := schemaKey{tool.ServerID, tool.Name, tool.UpdatedAt}
	var sch *jsonschema.Schema
	if v, ok := g.schemas.Load(key); ok {
		sch = v.(*jsonschema.Schema)
	} else {
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(tool.InputSchema))
		if err != nil {
			return fmt.Errorf("saved schema is invalid: %v", err)
		}
		c := jsonschema.NewCompiler()
		url := "gateway:///" + tool.ServerID + "/" + tool.Name + ".json"
		if err := c.AddResource(url, doc); err != nil {
			return fmt.Errorf("saved schema is invalid: %v", err)
		}
		sch, err = c.Compile(url)
		if err != nil {
			return fmt.Errorf("saved schema is invalid: %v", err)
		}
		g.schemas.Store(key, sch)
	}
	if err := sch.Validate(any(args)); err != nil {
		return errors.New(strings.ReplaceAll(err.Error(), "\n", "; "))
	}
	return nil
}

func newExecutionID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err) // the OS random source failing is not recoverable
	}
	return "ex-" + hex.EncodeToString(b)
}
