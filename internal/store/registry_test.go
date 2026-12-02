package store

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
)

func TestToolRegistry(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	server := randomID("devices-")

	if err := s.UpsertServer(ctx, "rick", Server{ID: server, URL: "http://mcp-devices.poc.svc:8000/mcp"}); err != nil {
		t.Fatal(err)
	}
	schema := json.RawMessage(`{"type":"object","properties":{"device_id":{"type":"string","pattern":"^R[0-9]+$"}},"required":["device_id"],"additionalProperties":false}`)
	tools := []Tool{
		{ServerID: server, Name: "reboot_device", Description: "Reboot a router", InputSchema: schema,
			Setting: RequireApproval, AllowedAgents: []string{"agent-backend"}},
		{ServerID: server, Name: "get_device", Description: "Read a router's status", InputSchema: schema,
			Setting: Allow, AllowedAgents: []string{"agent-backend", "background-agent"},
			PIIExemptions: []PIIExemption{{Field: "serial", Kind: "phone"}}},
		{ServerID: server, Name: "factory_reset", Description: "Erase a router", InputSchema: schema,
			Setting: Deny, AllowedAgents: []string{"agent-backend"}},
	}
	for _, tool := range tools {
		if err := s.UpsertTool(ctx, "rick", tool); err != nil {
			t.Fatal(err)
		}
	}

	got, err := s.GetTool(ctx, server, "reboot_device")
	if err != nil {
		t.Fatal(err)
	}
	if got.Setting != RequireApproval || got.ExpirySeconds != 600 || got.PollIntervalSeconds != 5 || got.AllowPIIInResults {
		t.Fatalf("defaults not applied: %+v", got)
	}
	if !got.AgentAllowed("agent-backend") || got.AgentAllowed("background-agent") {
		t.Fatalf("allowed agents wrong: %v", got.AllowedAgents)
	}

	get, _ := s.GetTool(ctx, server, "get_device")
	if !get.Exempt("serial", "phone") || get.Exempt("serial", "email") || get.Exempt("owner", "phone") {
		t.Fatalf("exemptions wrong: %+v", get.PIIExemptions)
	}

	if _, err := s.GetTool(ctx, server, "not_registered"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unregistered tool err = %v", err)
	}

	// The chat agent sees reboot and get, never the denied tool.
	visible, err := s.ListVisibleTools(ctx, server, "agent-backend")
	if err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for _, v := range visible {
		names = append(names, v.Name)
	}
	if len(names) != 2 || names[0] != "get_device" || names[1] != "reboot_device" {
		t.Fatalf("agent-backend sees %v", names)
	}
	// The background agent sees only the tool it is allowed to use.
	visible, _ = s.ListVisibleTools(ctx, server, "background-agent")
	if len(visible) != 1 || visible[0].Name != "get_device" {
		t.Fatalf("background-agent sees %v", visible)
	}
	// An unknown agent sees nothing.
	if visible, _ = s.ListVisibleTools(ctx, server, "someone-else"); len(visible) != 0 {
		t.Fatalf("unknown agent sees %v", visible)
	}

	// Changing a setting is audited with the admin's name.
	tools[0].Setting = Allow
	if err := s.UpsertTool(ctx, "rick", tools[0]); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM audit_events
		WHERE event = 'tool_changed' AND server_id = $1 AND tool_name = 'reboot_device' AND admin_id = 'rick'`,
		server).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("audit events = %d, want 2", n)
	}
}

func TestToolValidation(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	server := randomID("devices-")
	_ = s.UpsertServer(ctx, "rick", Server{ID: server, URL: "http://x"})
	bad := []Tool{
		{ServerID: server, Name: "x", Description: "d", InputSchema: json.RawMessage(`{}`), Setting: "MAYBE"},
		{ServerID: server, Name: "x", Description: "d", InputSchema: json.RawMessage(`{not json`), Setting: Allow},
		{ServerID: server, Name: "", Description: "d", InputSchema: json.RawMessage(`{}`), Setting: Allow},
		{ServerID: server, Name: "submit_approval", Description: "d", InputSchema: json.RawMessage(`{}`), Setting: Allow},
		{ServerID: server, Name: "get_execution_result", Description: "d", InputSchema: json.RawMessage(`{}`), Setting: Allow},
	}
	for i, tool := range bad {
		if err := s.UpsertTool(ctx, "rick", tool); err == nil {
			t.Errorf("case %d: expected an error", i)
		}
	}
}

func TestPeopleHaveOneRole(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	id := randomID("person-")
	if err := s.UpsertPerson(ctx, "uma", Person{ID: id, DisplayName: "Alice", Role: RoleEmployee, Active: true}); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertPerson(ctx, "uma", Person{ID: id, DisplayName: "Alice", Role: "SUPERUSER", Active: true}); err == nil {
		t.Fatal("unknown role must be refused")
	}
	p, err := s.GetPerson(ctx, id)
	if err != nil || p.Role != RoleEmployee {
		t.Fatalf("person = %+v, err = %v", p, err)
	}
}
