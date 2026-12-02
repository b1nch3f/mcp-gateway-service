package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
)

// Setting is a tool's rule (design §8).
type Setting string

const (
	Allow           Setting = "ALLOW"
	RequireApproval Setting = "REQUIRE_APPROVAL"
	Deny            Setting = "DENY"
)

// Role is a person's single role (design §7).
type Role string

const (
	RoleEmployee  Role = "EMPLOYEE"
	RoleUserAdmin Role = "USER_ADMIN"
	RoleRuleAdmin Role = "RULE_ADMIN"
)

// ReservedToolNames are the gateway's own tools. No registered tool may use
// these names (design §12).
var ReservedToolNames = []string{"get_execution_result", "submit_approval"}

// Server is a registered MCP server.
type Server struct {
	ID  string
	URL string
}

// PIIExemption turns off one personal data check for one field of a tool.
type PIIExemption struct {
	Field string `json:"field"` // for example "serial" or "items[].serial"
	Kind  string `json:"kind"`  // for example "phone"
}

// Tool is a registered tool and its settings.
type Tool struct {
	ServerID            string
	Name                string
	Description         string
	InputSchema         json.RawMessage
	Setting             Setting
	AllowedAgents       []string
	ExpirySeconds       int
	PollIntervalSeconds int
	NotifyOnRun         bool
	Sensitive           bool
	// AllowPIIInResults turns off redaction of personal data in this tool's
	// results. Off unless a rule admin turns it on, so results are redacted
	// by default.
	AllowPIIInResults bool
	PIIExemptions       []PIIExemption
	UpdatedAt           time.Time
}

// Expiry returns how long a request for this tool waits for confirmation.
func (t Tool) Expiry() time.Duration { return time.Duration(t.ExpirySeconds) * time.Second }

// AgentAllowed reports whether an agent may use the tool. An empty list
// allows no agents.
func (t Tool) AgentAllowed(agentID string) bool { return slices.Contains(t.AllowedAgents, agentID) }

// Exempt reports whether a personal data check is turned off for a field.
func (t Tool) Exempt(field, kind string) bool {
	for _, e := range t.PIIExemptions {
		if e.Field == field && e.Kind == kind {
			return true
		}
	}
	return false
}

func (t Tool) validate() error {
	switch t.Setting {
	case Allow, RequireApproval, Deny:
	default:
		return fmt.Errorf("unknown setting %q", t.Setting)
	}
	if t.ServerID == "" || t.Name == "" || t.Description == "" {
		return errors.New("server, name and description are required")
	}
	if slices.Contains(ReservedToolNames, t.Name) {
		return fmt.Errorf("tool name %q is reserved for the gateway", t.Name)
	}
	if !json.Valid(t.InputSchema) {
		return errors.New("input schema must be valid JSON")
	}
	if t.ExpirySeconds <= 0 || t.PollIntervalSeconds <= 0 {
		return errors.New("expiry and polling interval must be positive")
	}
	return nil
}

// Person is someone who can confirm requests or administer the gateway.
type Person struct {
	ID          string `json:"id"` // identity provider subject
	DisplayName string `json:"display_name"`
	Role        Role   `json:"role"`
	Active      bool   `json:"active"`
}

func adminAudit(ctx context.Context, tx pgx.Tx, admin, event, serverID, tool string, detail map[string]any) error {
	d, err := json.Marshal(detail)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO audit_events (event, server_id, tool_name, admin_id, details)
		VALUES ($1, $2, $3, $4, $5)`, event, nullable(serverID), nullable(tool), admin, d)
	return err
}

// UpsertServer registers or updates an MCP server.
func (s *Store) UpsertServer(ctx context.Context, admin string, srv Server) error {
	if srv.ID == "" || srv.URL == "" {
		return errors.New("server ID and URL are required")
	}
	return s.inTx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO servers (server_id, url) VALUES ($1, $2)
			ON CONFLICT (server_id) DO UPDATE SET url = excluded.url`, srv.ID, srv.URL); err != nil {
			return err
		}
		return adminAudit(ctx, tx, admin, "server_registered", srv.ID, "", map[string]any{"url": srv.URL})
	})
}

// GetServer returns a registered server.
func (s *Store) GetServer(ctx context.Context, id string) (*Server, error) {
	var srv Server
	err := s.pool.QueryRow(ctx, `SELECT server_id, url FROM servers WHERE server_id = $1`, id).Scan(&srv.ID, &srv.URL)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &srv, err
}

// UpsertTool registers a tool or changes its settings. The change and the
// full new settings are audited.
func (s *Store) UpsertTool(ctx context.Context, admin string, t Tool) error {
	if t.ExpirySeconds == 0 {
		t.ExpirySeconds = 600
	}
	if t.PollIntervalSeconds == 0 {
		t.PollIntervalSeconds = 5
	}
	if t.AllowedAgents == nil {
		t.AllowedAgents = []string{}
	}
	if t.PIIExemptions == nil {
		t.PIIExemptions = []PIIExemption{}
	}
	if err := t.validate(); err != nil {
		return err
	}
	exemptions, err := json.Marshal(t.PIIExemptions)
	if err != nil {
		return err
	}
	return s.inTx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO tools (server_id, tool_name, description, input_schema, setting,
				allowed_agents, expiry_seconds, poll_interval_seconds, notify_on_run, sensitive, allow_pii_in_results,
				pii_exemptions, updated_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, now())
			ON CONFLICT (server_id, tool_name) DO UPDATE SET
				description = excluded.description, input_schema = excluded.input_schema,
				setting = excluded.setting, allowed_agents = excluded.allowed_agents,
				expiry_seconds = excluded.expiry_seconds, poll_interval_seconds = excluded.poll_interval_seconds,
				notify_on_run = excluded.notify_on_run, sensitive = excluded.sensitive,
				allow_pii_in_results = excluded.allow_pii_in_results, pii_exemptions = excluded.pii_exemptions,
				updated_at = now()`,
			t.ServerID, t.Name, t.Description, []byte(t.InputSchema), string(t.Setting), t.AllowedAgents,
			t.ExpirySeconds, t.PollIntervalSeconds, t.NotifyOnRun, t.Sensitive, t.AllowPIIInResults, exemptions); err != nil {
			return err
		}
		return adminAudit(ctx, tx, admin, "tool_changed", t.ServerID, t.Name, map[string]any{
			"setting": t.Setting, "allowed_agents": t.AllowedAgents, "expiry_seconds": t.ExpirySeconds,
			"poll_interval_seconds": t.PollIntervalSeconds, "notify_on_run": t.NotifyOnRun,
			"sensitive": t.Sensitive, "allow_pii_in_results": t.AllowPIIInResults, "pii_exemptions": t.PIIExemptions,
		})
	})
}

const toolColumns = `server_id, tool_name, description, input_schema, setting, allowed_agents, expiry_seconds,
	poll_interval_seconds, notify_on_run, sensitive, allow_pii_in_results, pii_exemptions, updated_at`

func scanTool(row pgx.Row) (*Tool, error) {
	var t Tool
	var setting string
	var schema, exemptions []byte
	err := row.Scan(&t.ServerID, &t.Name, &t.Description, &schema, &setting, &t.AllowedAgents, &t.ExpirySeconds,
		&t.PollIntervalSeconds, &t.NotifyOnRun, &t.Sensitive, &t.AllowPIIInResults, &exemptions, &t.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	t.Setting = Setting(setting)
	t.InputSchema = schema
	if err := json.Unmarshal(exemptions, &t.PIIExemptions); err != nil {
		return nil, err
	}
	return &t, nil
}

// GetTool returns a registered tool. Unregistered tools return ErrNotFound,
// which callers treat as DENY.
func (s *Store) GetTool(ctx context.Context, serverID, name string) (*Tool, error) {
	return scanTool(s.pool.QueryRow(ctx, `SELECT `+toolColumns+` FROM tools WHERE server_id = $1 AND tool_name = $2`,
		serverID, name))
}

// ListVisibleTools returns the tools an agent may see on a server: those it is
// allowed to use and that are not denied, in name order.
func (s *Store) ListVisibleTools(ctx context.Context, serverID, agentID string) ([]Tool, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+toolColumns+` FROM tools
		WHERE server_id = $1 AND setting <> 'DENY' AND $2 = ANY (allowed_agents)
		ORDER BY tool_name`, serverID, agentID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Tool
	for rows.Next() {
		t, err := scanTool(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *t)
	}
	return out, rows.Err()
}

// UpsertPerson adds or updates a person. A person has exactly one role.
func (s *Store) UpsertPerson(ctx context.Context, admin string, p Person) error {
	switch p.Role {
	case RoleEmployee, RoleUserAdmin, RoleRuleAdmin:
	default:
		return fmt.Errorf("unknown role %q", p.Role)
	}
	if p.ID == "" || p.DisplayName == "" {
		return errors.New("person ID and display name are required")
	}
	return s.inTx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO people (person_id, display_name, role, active) VALUES ($1, $2, $3, $4)
			ON CONFLICT (person_id) DO UPDATE SET display_name = excluded.display_name,
				role = excluded.role, active = excluded.active`,
			p.ID, p.DisplayName, string(p.Role), p.Active); err != nil {
			return err
		}
		return adminAudit(ctx, tx, admin, "person_changed", "", "", map[string]any{
			"person_id": p.ID, "role": p.Role, "active": p.Active,
		})
	})
}

// GetPerson returns a person.
func (s *Store) GetPerson(ctx context.Context, id string) (*Person, error) {
	var p Person
	var role string
	err := s.pool.QueryRow(ctx, `SELECT person_id, display_name, role, active FROM people WHERE person_id = $1`, id).
		Scan(&p.ID, &p.DisplayName, &role, &p.Active)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	p.Role = Role(role)
	return &p, err
}
