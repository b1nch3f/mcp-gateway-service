-- MCP gateway schema (design §7, §8, §10, §11, §14).

CREATE TABLE IF NOT EXISTS servers (
    server_id   text PRIMARY KEY,
    url         text NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS tools (
    server_id             text NOT NULL REFERENCES servers (server_id),
    tool_name             text NOT NULL,
    description           text NOT NULL,
    input_schema          jsonb NOT NULL,
    setting               text NOT NULL CHECK (setting IN ('ALLOW', 'REQUIRE_APPROVAL', 'DENY')),
    allowed_agents        text[] NOT NULL DEFAULT '{}',
    expiry_seconds        integer NOT NULL DEFAULT 600 CHECK (expiry_seconds > 0),
    poll_interval_seconds integer NOT NULL DEFAULT 5 CHECK (poll_interval_seconds > 0),
    notify_on_run         boolean NOT NULL DEFAULT false,
    sensitive             boolean NOT NULL DEFAULT false,
    allow_pii_in_results  boolean NOT NULL DEFAULT false,  -- off: results are redacted
    pii_exemptions        jsonb NOT NULL DEFAULT '[]',
    updated_at            timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (server_id, tool_name)
);

-- One role per person (design §7).
CREATE TABLE IF NOT EXISTS people (
    person_id    text PRIMARY KEY,          -- Entra ID / Keycloak subject
    display_name text NOT NULL,
    role         text NOT NULL CHECK (role IN ('EMPLOYEE', 'USER_ADMIN', 'RULE_ADMIN')),
    active       boolean NOT NULL DEFAULT true,
    created_at   timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS passkeys (
    credential_id   bytea PRIMARY KEY,
    person_id       text NOT NULL REFERENCES people (person_id),
    public_key      bytea NOT NULL,
    sign_count      bigint NOT NULL DEFAULT 0,
    aaguid          bytea,
    backup_eligible boolean NOT NULL DEFAULT false,
    enrolled_by     text NOT NULL,
    created_at      timestamptz NOT NULL DEFAULT now(),
    revoked_at      timestamptz
);

CREATE TABLE IF NOT EXISTS enrolment_codes (
    code_hash   bytea PRIMARY KEY,           -- SHA-256 of the code; the code itself is never stored
    person_id   text NOT NULL REFERENCES people (person_id),
    issued_by   text NOT NULL,
    expires_at  timestamptz NOT NULL,
    used_at     timestamptz
);

CREATE TABLE IF NOT EXISTS executions (
    execution_id  text PRIMARY KEY,
    server_id     text NOT NULL,
    tool_name     text NOT NULL,
    agent_id      text NOT NULL,
    employee_id   text,                      -- set for chat requests
    request       bytea NOT NULL,            -- exact stored request bytes
    state         text NOT NULL CHECK (state IN (
                      'PENDING', 'APPROVED', 'REJECTED', 'EXPIRED', 'CANCELLED',
                      'EXECUTING', 'PROCESSING', 'SUCCEEDED', 'FAILED', 'UNKNOWN')),
    expires_at    timestamptz NOT NULL,      -- confirmation deadline
    start_by      timestamptz,               -- set at approval: must start before this
    result        jsonb,
    result_error  text,
    created_at    timestamptz NOT NULL DEFAULT now(),
    updated_at    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS executions_state_idx ON executions (state, updated_at);

-- Confirmation challenges. Each works once (design §10).
CREATE TABLE IF NOT EXISTS challenges (
    challenge     bytea PRIMARY KEY,
    execution_id  text NOT NULL REFERENCES executions (execution_id),
    person_id     text NOT NULL,
    nonce         bytea NOT NULL,
    expires_at    timestamptz NOT NULL,
    used_at       timestamptz
);

-- Evidence for each confirmation (design §10.1, §14.1). Also copied to write-once storage.
CREATE TABLE IF NOT EXISTS approval_evidence (
    execution_id        text PRIMARY KEY REFERENCES executions (execution_id),
    person_id           text NOT NULL,
    credential_id       bytea NOT NULL,
    challenge           bytea NOT NULL,
    nonce               bytea NOT NULL,
    client_data_json    bytea NOT NULL,
    authenticator_data  bytea NOT NULL,
    signature           bytea NOT NULL,
    rp_id               text NOT NULL,
    origin              text NOT NULL,
    worm_object_key     text NOT NULL,
    created_at          timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS audit_events (
    id            bigserial PRIMARY KEY,
    at            timestamptz NOT NULL DEFAULT now(),
    event         text NOT NULL,
    execution_id  text,
    agent_id      text,
    person_id     text,
    server_id     text,
    tool_name     text,
    admin_id      text,
    state         text,
    reason        text,
    details       jsonb NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS audit_events_execution_idx ON audit_events (execution_id);
