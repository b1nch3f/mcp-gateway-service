-- Full WebAuthn credential (public key, flags, transports) for each passkey.
ALTER TABLE passkeys ADD COLUMN IF NOT EXISTS credential jsonb;

-- Server-side state between the two steps of passkey enrolment.
CREATE TABLE IF NOT EXISTS enrolment_sessions (
    session_id  text PRIMARY KEY,
    person_id   text NOT NULL REFERENCES people (person_id),
    code_hash   bytea NOT NULL,
    data        jsonb NOT NULL,              -- webauthn.SessionData
    expires_at  timestamptz NOT NULL,
    used_at     timestamptz
);

-- The WebAuthn library's session data for each confirmation challenge.
ALTER TABLE challenges ADD COLUMN IF NOT EXISTS session jsonb;
