package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// IssueEnrolmentCode records a new enrolment code for an employee. Only a
// user admin may issue codes, and never for themselves (design §7). Only the
// code's hash is stored.
func (s *Store) IssueEnrolmentCode(ctx context.Context, adminID, personID string, codeHash []byte, expiresAt time.Time) error {
	if adminID == personID {
		return errors.New("admins cannot issue enrolment codes for themselves")
	}
	return s.inTx(ctx, func(tx pgx.Tx) error {
		var ok bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM people WHERE person_id = $1 AND role = 'USER_ADMIN' AND active)`,
			adminID).Scan(&ok); err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("%w: only an active user admin can issue enrolment codes", ErrConflict)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO enrolment_codes (code_hash, person_id, issued_by, expires_at)
			VALUES ($1, $2, $3, $4)`, codeHash, personID, adminID, expiresAt); err != nil {
			return err
		}
		return adminAudit(ctx, tx, adminID, "enrolment_code_issued", "", "", map[string]any{"person_id": personID, "expires_at": expiresAt})
	})
}

// CheckEnrolmentCode reports whether a code is valid, unused and issued for
// this person. It does not use the code.
func (s *Store) CheckEnrolmentCode(ctx context.Context, personID string, codeHash []byte) error {
	var ok bool
	err := s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM enrolment_codes
		WHERE code_hash = $1 AND person_id = $2 AND used_at IS NULL AND expires_at > now())`, codeHash, personID).Scan(&ok)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("%w: enrolment code is wrong, used, expired or for someone else", ErrConflict)
	}
	return nil
}

// EnrolmentSession holds the server side of a passkey enrolment in progress.
type EnrolmentSession struct {
	ID        string
	PersonID  string
	CodeHash  []byte
	Data      json.RawMessage
	ExpiresAt time.Time
}

// SaveEnrolmentSession stores a new enrolment session.
func (s *Store) SaveEnrolmentSession(ctx context.Context, es EnrolmentSession) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO enrolment_sessions (session_id, person_id, code_hash, data, expires_at)
		VALUES ($1, $2, $3, $4, $5)`, es.ID, es.PersonID, es.CodeHash, []byte(es.Data), es.ExpiresAt)
	return err
}

// GetEnrolmentSession returns an unused, unexpired session for this person.
func (s *Store) GetEnrolmentSession(ctx context.Context, id, personID string) (*EnrolmentSession, error) {
	var es EnrolmentSession
	var data []byte
	err := s.pool.QueryRow(ctx, `SELECT session_id, person_id, code_hash, data, expires_at FROM enrolment_sessions
		WHERE session_id = $1 AND person_id = $2 AND used_at IS NULL AND expires_at > now()`, id, personID).
		Scan(&es.ID, &es.PersonID, &es.CodeHash, &data, &es.ExpiresAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	es.Data = data
	return &es, err
}

// NewPasskey is a verified passkey registration.
type NewPasskey struct {
	CredentialID   []byte
	PersonID       string
	PublicKey      []byte
	AAGUID         []byte
	BackupEligible bool
	SignCount      uint32
	Credential     json.RawMessage // full webauthn.Credential
}

// CompleteEnrolment saves a verified passkey in one transaction: it uses the
// enrolment session and the code, and records who issued the code as the
// enrolling admin. If the code was used meanwhile, nothing is saved.
func (s *Store) CompleteEnrolment(ctx context.Context, sessionID string, pk NewPasskey) (enrolledBy string, err error) {
	err = s.inTx(ctx, func(tx pgx.Tx) error {
		var codeHash []byte
		if err := tx.QueryRow(ctx, `UPDATE enrolment_sessions SET used_at = now()
			WHERE session_id = $1 AND person_id = $2 AND used_at IS NULL AND expires_at > now()
			RETURNING code_hash`, sessionID, pk.PersonID).Scan(&codeHash); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return fmt.Errorf("%w: enrolment session used or expired", ErrConflict)
			}
			return err
		}
		if err := tx.QueryRow(ctx, `UPDATE enrolment_codes SET used_at = now()
			WHERE code_hash = $1 AND person_id = $2 AND used_at IS NULL AND expires_at > now()
			RETURNING issued_by`, codeHash, pk.PersonID).Scan(&enrolledBy); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return fmt.Errorf("%w: enrolment code used or expired", ErrConflict)
			}
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO passkeys
			(credential_id, person_id, public_key, sign_count, aaguid, backup_eligible, enrolled_by, credential)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
			pk.CredentialID, pk.PersonID, pk.PublicKey, int64(pk.SignCount), pk.AAGUID, pk.BackupEligible,
			enrolledBy, []byte(pk.Credential)); err != nil {
			return err
		}
		return adminAudit(ctx, tx, enrolledBy, "passkey_enrolled", "", "", map[string]any{
			"person_id": pk.PersonID, "credential_id": fmt.Sprintf("%x", pk.CredentialID),
		})
	})
	return enrolledBy, err
}

// Passkey is an active passkey.
type Passkey struct {
	CredentialID []byte
	SignCount    uint32
	Credential   json.RawMessage
}

// ActivePasskeys returns a person's passkeys that have not been revoked.
func (s *Store) ActivePasskeys(ctx context.Context, personID string) ([]Passkey, error) {
	rows, err := s.pool.Query(ctx, `SELECT credential_id, sign_count, coalesce(credential, 'null'::jsonb) FROM passkeys
		WHERE person_id = $1 AND revoked_at IS NULL ORDER BY created_at`, personID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Passkey
	for rows.Next() {
		var p Passkey
		var count int64
		var cred []byte
		if err := rows.Scan(&p.CredentialID, &count, &cred); err != nil {
			return nil, err
		}
		p.SignCount = uint32(count)
		p.Credential = cred
		out = append(out, p)
	}
	return out, rows.Err()
}

// RevokePasskey revokes a passkey. Only a user admin may do this.
func (s *Store) RevokePasskey(ctx context.Context, adminID string, credentialID []byte) error {
	return s.inTx(ctx, func(tx pgx.Tx) error {
		var ok bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM people WHERE person_id = $1 AND role = 'USER_ADMIN' AND active)`,
			adminID).Scan(&ok); err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("%w: only an active user admin can revoke passkeys", ErrConflict)
		}
		tag, err := tx.Exec(ctx, `UPDATE passkeys SET revoked_at = now() WHERE credential_id = $1 AND revoked_at IS NULL`, credentialID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrNotFound
		}
		return adminAudit(ctx, tx, adminID, "passkey_revoked", "", "", map[string]any{"credential_id": fmt.Sprintf("%x", credentialID)})
	})
}

// EnrolmentCodeIssuer returns the user admin who issued a still-valid code.
func (s *Store) EnrolmentCodeIssuer(ctx context.Context, personID string, codeHash []byte) (string, error) {
	var issuer string
	err := s.pool.QueryRow(ctx, `SELECT issued_by FROM enrolment_codes
		WHERE code_hash = $1 AND person_id = $2 AND used_at IS NULL AND expires_at > now()`, codeHash, personID).Scan(&issuer)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", fmt.Errorf("%w: enrolment code is wrong, used, expired or for someone else", ErrConflict)
	}
	return issuer, err
}
