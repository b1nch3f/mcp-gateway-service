package store

import (
	"context"
	"encoding/json"
)

// CallAudit records a call that did not create a stored request, such as a
// denied call (design §14.1).
type CallAudit struct {
	Event    string // for example "denied"
	AgentID  string
	PersonID string
	ServerID string
	ToolName string
	Reason   string
	Detail   map[string]any // never personal data or argument values
}

// AuditCall saves a call audit event.
func (s *Store) AuditCall(ctx context.Context, a CallAudit) error {
	if a.Detail == nil {
		a.Detail = map[string]any{}
	}
	d, err := json.Marshal(a.Detail)
	if err != nil {
		return err
	}
	_, err = s.pool.Exec(ctx, `INSERT INTO audit_events (event, agent_id, person_id, server_id, tool_name, reason, details)
		VALUES ($1, $2, $3, $4, $5, $6, $7)`,
		a.Event, nullable(a.AgentID), nullable(a.PersonID), nullable(a.ServerID), nullable(a.ToolName), nullable(a.Reason), d)
	return err
}
