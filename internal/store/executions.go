package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"mcp-gateway-service/internal/state"
)

// ConfirmWindow is how long a confirmed request has to start (design §11).
const ConfirmWindow = 5 * time.Minute

// Execution is one stored request.
type Execution struct {
	ID          string
	ServerID    string
	ToolName    string
	AgentID     string
	EmployeeID  string // empty for requests without an employee
	Request     []byte // exact stored request bytes
	State       state.State
	ExpiresAt   time.Time
	StartBy     *time.Time
	Result      json.RawMessage
	ResultError string
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

// Audit is an audit event saved alongside a change.
type Audit struct {
	Event  string
	Reason string
	Admin  string
	Detail map[string]any
}

const executionColumns = `execution_id, server_id, tool_name, agent_id, coalesce(employee_id, ''),
	request, state, expires_at, start_by, result, coalesce(result_error, ''), created_at, updated_at`

func scanExecution(row pgx.Row) (*Execution, error) {
	var e Execution
	var st string
	err := row.Scan(&e.ID, &e.ServerID, &e.ToolName, &e.AgentID, &e.EmployeeID,
		&e.Request, &st, &e.ExpiresAt, &e.StartBy, &e.Result, &e.ResultError, &e.CreatedAt, &e.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	e.State = state.State(st)
	return &e, nil
}

func nullable(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func insertAudit(ctx context.Context, tx pgx.Tx, e *Execution, to state.State, a Audit) error {
	detail := a.Detail
	if detail == nil {
		detail = map[string]any{}
	}
	d, err := json.Marshal(detail)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO audit_events
		(event, execution_id, agent_id, person_id, server_id, tool_name, admin_id, state, reason, details)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
		a.Event, e.ID, e.AgentID, nullable(e.EmployeeID), e.ServerID, e.ToolName,
		nullable(a.Admin), string(to), nullable(a.Reason), d)
	return err
}

// CreateExecution stores a new request in the given initial state, with its
// audit event. Approval-required requests start as PENDING; allowed calls
// start as EXECUTING because they are sent immediately.
func (s *Store) CreateExecution(ctx context.Context, e *Execution, a Audit) error {
	if e.State != state.Pending && e.State != state.Executing {
		return fmt.Errorf("new executions must start as PENDING or EXECUTING, not %s", e.State)
	}
	return s.inTx(ctx, func(tx pgx.Tx) error {
		row := tx.QueryRow(ctx, `INSERT INTO executions
			(execution_id, server_id, tool_name, agent_id, employee_id, request, state, expires_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
			RETURNING created_at, updated_at`,
			e.ID, e.ServerID, e.ToolName, e.AgentID, nullable(e.EmployeeID), e.Request, string(e.State), e.ExpiresAt)
		if err := row.Scan(&e.CreatedAt, &e.UpdatedAt); err != nil {
			return err
		}
		if a.Event == "" {
			a.Event = "created"
		}
		return insertAudit(ctx, tx, e, e.State, a)
	})
}

// GetExecution returns one stored request.
func (s *Store) GetExecution(ctx context.Context, id string) (*Execution, error) {
	return scanExecution(s.pool.QueryRow(ctx, `SELECT `+executionColumns+` FROM executions WHERE execution_id = $1`, id))
}

// Transition changes a request from one state to another if, and only if, it
// is still in the expected state. It returns ErrConflict otherwise.
func (s *Store) Transition(ctx context.Context, id string, from, to state.State, a Audit) error {
	if !state.CanTransition(from, to) {
		return fmt.Errorf("transition %s -> %s is not allowed", from, to)
	}
	return s.inTx(ctx, func(tx pgx.Tx) error {
		e, err := scanExecution(tx.QueryRow(ctx, `UPDATE executions SET state = $3, updated_at = now()
			WHERE execution_id = $1 AND state = $2
			RETURNING `+executionColumns, id, string(from), string(to)))
		if errors.Is(err, ErrNotFound) {
			return ErrConflict
		}
		if err != nil {
			return err
		}
		if a.Event == "" {
			a.Event = "state_change"
		}
		return insertAudit(ctx, tx, e, to, a)
	})
}

// Reject moves a pending request to REJECTED, but only for the employee it
// belongs to and only before it expires.
func (s *Store) Reject(ctx context.Context, id, employeeID string) error {
	return s.inTx(ctx, func(tx pgx.Tx) error {
		e, err := scanExecution(tx.QueryRow(ctx, `UPDATE executions SET state = 'REJECTED', updated_at = now()
			WHERE execution_id = $1 AND state = 'PENDING' AND employee_id = $2 AND expires_at > now()
			RETURNING `+executionColumns, id, employeeID))
		if errors.Is(err, ErrNotFound) {
			return ErrConflict
		}
		if err != nil {
			return err
		}
		return insertAudit(ctx, tx, e, state.Rejected, Audit{Event: "rejected"})
	})
}

// Challenge is a confirmation challenge issued for one request and employee.
type Challenge struct {
	Challenge   []byte
	ExecutionID string
	PersonID    string
	Nonce       []byte
	ExpiresAt   time.Time
	Session     json.RawMessage // webauthn.SessionData
}

// SaveChallenge records a newly issued challenge.
func (s *Store) SaveChallenge(ctx context.Context, c Challenge) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO challenges (challenge, execution_id, person_id, nonce, expires_at, session)
		VALUES ($1, $2, $3, $4, $5, $6)`, c.Challenge, c.ExecutionID, c.PersonID, c.Nonce, c.ExpiresAt, nullableJSON(c.Session))
	return err
}

// GetChallenge returns an unused, unexpired challenge.
func (s *Store) GetChallenge(ctx context.Context, challenge []byte) (*Challenge, error) {
	var c Challenge
	var session []byte
	err := s.pool.QueryRow(ctx, `SELECT challenge, execution_id, person_id, nonce, expires_at, session
		FROM challenges WHERE challenge = $1 AND used_at IS NULL AND expires_at > now()`, challenge).
		Scan(&c.Challenge, &c.ExecutionID, &c.PersonID, &c.Nonce, &c.ExpiresAt, &session)
	c.Session = session
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &c, err
}

// Evidence is what is kept for each confirmation (design §14.1).
type Evidence struct {
	ExecutionID       string
	PersonID          string
	CredentialID      []byte
	Challenge         []byte
	Nonce             []byte
	ClientDataJSON    []byte
	AuthenticatorData []byte
	Signature         []byte
	RPID              string
	Origin            string
	WORMObjectKey     string
	NewSignCount      uint32
}

// Approve records a verified confirmation in one transaction: it uses the
// challenge, checks that the passkey is still active and belongs to the
// request's employee, saves the evidence, and moves the request from PENDING
// to APPROVED. If any check fails, nothing changes and ErrConflict is
// returned.
//
// The caller must already have verified the passkey signature and written the
// evidence to write-once storage.
func (s *Store) Approve(ctx context.Context, ev Evidence) (*Execution, error) {
	var approved *Execution
	err := s.inTx(ctx, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE challenges SET used_at = now()
			WHERE challenge = $1 AND execution_id = $2 AND person_id = $3
			  AND used_at IS NULL AND expires_at > now()`,
			ev.Challenge, ev.ExecutionID, ev.PersonID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return fmt.Errorf("%w: challenge already used, expired or not for this request", ErrConflict)
		}

		tag, err = tx.Exec(ctx, `UPDATE passkeys SET sign_count = greatest(sign_count, $3)
			WHERE credential_id = $1 AND person_id = $2 AND revoked_at IS NULL
			  AND EXISTS (SELECT 1 FROM people p WHERE p.person_id = $2 AND p.active AND p.role = 'EMPLOYEE')`,
			ev.CredentialID, ev.PersonID, int64(ev.NewSignCount))
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return fmt.Errorf("%w: passkey revoked, not this employee's, or person cannot confirm", ErrConflict)
		}

		e, err := scanExecution(tx.QueryRow(ctx, `UPDATE executions
			SET state = 'APPROVED', start_by = now() + $3::interval, updated_at = now()
			WHERE execution_id = $1 AND state = 'PENDING' AND employee_id = $2 AND expires_at > now()
			RETURNING `+executionColumns,
			ev.ExecutionID, ev.PersonID, fmt.Sprintf("%d seconds", int(ConfirmWindow.Seconds()))))
		if errors.Is(err, ErrNotFound) {
			return fmt.Errorf("%w: request not pending, expired, or not this employee's", ErrConflict)
		}
		if err != nil {
			return err
		}

		if _, err := tx.Exec(ctx, `INSERT INTO approval_evidence
			(execution_id, person_id, credential_id, challenge, nonce, client_data_json,
			 authenticator_data, signature, rp_id, origin, worm_object_key)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
			ev.ExecutionID, ev.PersonID, ev.CredentialID, ev.Challenge, ev.Nonce, ev.ClientDataJSON,
			ev.AuthenticatorData, ev.Signature, ev.RPID, ev.Origin, ev.WORMObjectKey); err != nil {
			return err
		}
		approved = e
		return insertAudit(ctx, tx, e, state.Approved, Audit{
			Event:  "approved",
			Detail: map[string]any{"credential_id": fmt.Sprintf("%x", ev.CredentialID), "worm_object_key": ev.WORMObjectKey},
		})
	})
	if err != nil {
		return nil, err
	}
	return approved, nil
}

// ClaimForDispatch moves an approved request to EXECUTING if it is still
// within its start window. Only one caller can succeed; everyone else gets
// ErrConflict. The returned request is the one to send.
func (s *Store) ClaimForDispatch(ctx context.Context, id string) (*Execution, error) {
	var claimed *Execution
	err := s.inTx(ctx, func(tx pgx.Tx) error {
		e, err := scanExecution(tx.QueryRow(ctx, `UPDATE executions SET state = 'EXECUTING', updated_at = now()
			WHERE execution_id = $1 AND state = 'APPROVED' AND start_by > now()
			RETURNING `+executionColumns, id))
		if errors.Is(err, ErrNotFound) {
			return ErrConflict
		}
		if err != nil {
			return err
		}
		claimed = e
		return insertAudit(ctx, tx, e, state.Executing, Audit{Event: "dispatching"})
	})
	return claimed, err
}

// RecordOutcome moves a dispatched request to its next state and saves the
// result or error. It succeeds only from the expected state.
func (s *Store) RecordOutcome(ctx context.Context, id string, from, to state.State, result json.RawMessage, errText string) error {
	if !state.CanTransition(from, to) {
		return fmt.Errorf("transition %s -> %s is not allowed", from, to)
	}
	return s.inTx(ctx, func(tx pgx.Tx) error {
		e, err := scanExecution(tx.QueryRow(ctx, `UPDATE executions
			SET state = $3, result = coalesce($4, result), result_error = $5, updated_at = now()
			WHERE execution_id = $1 AND state = $2
			RETURNING `+executionColumns, id, string(from), string(to), nullableJSON(result), nullable(errText)))
		if errors.Is(err, ErrNotFound) {
			return ErrConflict
		}
		if err != nil {
			return err
		}
		return insertAudit(ctx, tx, e, to, Audit{Event: "outcome", Reason: errText})
	})
}

// TouchProcessing records that a PROCESSING request was checked, without
// changing its state.
func (s *Store) TouchProcessing(ctx context.Context, id string) error {
	_, err := s.pool.Exec(ctx, `UPDATE executions SET updated_at = now()
		WHERE execution_id = $1 AND state = 'PROCESSING'`, id)
	return err
}

func nullableJSON(b json.RawMessage) any {
	if len(b) == 0 {
		return nil
	}
	return []byte(b)
}

// ExpireDue expires pending requests past their deadline and approved
// requests that did not start in time. It never runs anything.
func (s *Store) ExpireDue(ctx context.Context) (int64, error) {
	tag, err := s.pool.Exec(ctx, `WITH expired AS (
			UPDATE executions SET state = 'EXPIRED', updated_at = now()
			WHERE (state = 'PENDING' AND expires_at <= now())
			   OR (state = 'APPROVED' AND start_by <= now())
			RETURNING execution_id, agent_id, employee_id, server_id, tool_name)
		INSERT INTO audit_events (event, execution_id, agent_id, person_id, server_id, tool_name, state, reason)
		SELECT 'state_change', execution_id, agent_id, employee_id, server_id, tool_name, 'EXPIRED', 'expired'
		FROM expired`)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// MarkStaleUnknown changes requests stuck in EXECUTING for longer than
// olderThan, for example after a crash, to UNKNOWN. They are never retried.
func (s *Store) MarkStaleUnknown(ctx context.Context, olderThan time.Duration) ([]string, error) {
	rows, err := s.pool.Query(ctx, `WITH stale AS (
			UPDATE executions SET state = 'UNKNOWN', result_error = 'no outcome recorded after dispatch', updated_at = now()
			WHERE state = 'EXECUTING' AND updated_at < now() - $1::interval
			RETURNING execution_id, agent_id, employee_id, server_id, tool_name),
		audited AS (
			INSERT INTO audit_events (event, execution_id, agent_id, person_id, server_id, tool_name, state, reason)
			SELECT 'state_change', execution_id, agent_id, employee_id, server_id, tool_name, 'UNKNOWN', 'stale'
			FROM stale)
		SELECT execution_id FROM stale`, fmt.Sprintf("%d seconds", int(olderThan.Seconds())))
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// ListByState returns request IDs in a state, oldest update first.
func (s *Store) ListByState(ctx context.Context, st state.State, limit int) ([]string, error) {
	rows, err := s.pool.Query(ctx, `SELECT execution_id FROM executions
		WHERE state = $1 ORDER BY updated_at LIMIT $2`, string(st), limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}
