// Package confirm handles passkeys: supervised enrolment (design §7) and the
// employee's confirmation of a stored request (design §10).
//
// The confirmation challenge is calculated from the exact stored request
// (design §10.1). Before an approval is recorded, its evidence is written to
// write-once storage; if that fails, nothing is approved.
package confirm

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"mcp-gateway-service/internal/auth"
	"mcp-gateway-service/internal/challenge"
	"mcp-gateway-service/internal/request"
	"mcp-gateway-service/internal/state"
	"mcp-gateway-service/internal/store"
	"mcp-gateway-service/internal/worm"
)

// Service implements enrolment and confirmation.
type Service struct {
	Store    *store.Store
	WebAuthn *webauthn.WebAuthn
	WORM     worm.Store
	// Retention is how long evidence stays locked (design §14.1: 1 year).
	Retention time.Duration
	// ChallengeTTL limits how long one confirmation attempt stays valid.
	ChallengeTTL time.Duration
	// CodeTTL is how long an enrolment code stays valid.
	CodeTTL time.Duration
	// OnApproved is called after a confirmation is recorded, to start dispatch.
	OnApproved func(e *store.Execution)
}

// Errors returned to callers. Their messages are safe to show.
var (
	ErrNotFound     = errors.New("no such request for this employee")
	ErrNotPending   = errors.New("this request is no longer waiting for confirmation")
	ErrNoPasskey    = errors.New("no passkey is enrolled for this employee")
	ErrVerification = errors.New("passkey verification failed")
)

// NewWebAuthn returns the WebAuthn configuration: one RP ID, exact origins,
// and user verification required.
func NewWebAuthn(rpID, displayName string, origins []string) (*webauthn.WebAuthn, error) {
	return webauthn.New(&webauthn.Config{
		RPID:          rpID,
		RPDisplayName: displayName,
		RPOrigins:     origins,
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			ResidentKey:      protocol.ResidentKeyRequirementPreferred,
			UserVerification: protocol.VerificationRequired,
		},
		AttestationPreference: protocol.PreferNoAttestation,
	})
}

func (s *Service) retention() time.Duration {
	if s.Retention == 0 {
		return 365 * 24 * time.Hour
	}
	return s.Retention
}

// user adapts a person and their passkeys to the WebAuthn library.
type user struct {
	id    string
	name  string
	creds []webauthn.Credential
}

func (u *user) WebAuthnID() []byte                         { return []byte(u.id) }
func (u *user) WebAuthnName() string                       { return u.name }
func (u *user) WebAuthnDisplayName() string                { return u.name }
func (u *user) WebAuthnCredentials() []webauthn.Credential { return u.creds }

func (s *Service) loadUser(ctx context.Context, personID string) (*user, error) {
	p, err := s.Store.GetPerson(ctx, personID)
	if err != nil {
		return nil, err
	}
	keys, err := s.Store.ActivePasskeys(ctx, personID)
	if err != nil {
		return nil, err
	}
	u := &user{id: p.ID, name: p.DisplayName}
	for _, k := range keys {
		var c webauthn.Credential
		if err := json.Unmarshal(k.Credential, &c); err != nil {
			return nil, fmt.Errorf("stored passkey is unreadable: %w", err)
		}
		c.Authenticator.SignCount = k.SignCount
		u.creds = append(u.creds, c)
	}
	return u, nil
}

// ---- Enrolment (design §7) ----

var codeEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

func normaliseCode(code string) string {
	return strings.ToUpper(strings.NewReplacer("-", "", " ", "").Replace(code))
}

func hashCode(code string) []byte {
	h := sha256.Sum256([]byte(normaliseCode(code)))
	return h[:]
}

// IssueCode creates a single-use enrolment code for an employee. Only a user
// admin may do this. The code is returned once and never stored.
func (s *Service) IssueCode(ctx context.Context, adminID, personID string) (string, time.Time, error) {
	b := make([]byte, 10)
	if _, err := rand.Read(b); err != nil {
		return "", time.Time{}, err
	}
	raw := codeEncoding.EncodeToString(b) // 16 characters
	code := raw[0:4] + "-" + raw[4:8] + "-" + raw[8:12] + "-" + raw[12:16]
	ttl := s.CodeTTL
	if ttl == 0 {
		ttl = 15 * time.Minute
	}
	expires := time.Now().Add(ttl)
	if err := s.Store.IssueEnrolmentCode(ctx, adminID, personID, hashCode(code), expires); err != nil {
		return "", time.Time{}, err
	}
	return code, expires, nil
}

// BeginEnrolment starts enrolling a passkey. The person must be signed in
// (their own SSO token) and enter a valid code. Neither alone is enough.
func (s *Service) BeginEnrolment(ctx context.Context, personID, code string) (string, *protocol.CredentialCreation, error) {
	codeHash := hashCode(code)
	if err := s.Store.CheckEnrolmentCode(ctx, personID, codeHash); err != nil {
		return "", nil, err
	}
	u, err := s.loadUser(ctx, personID)
	if err != nil {
		return "", nil, err
	}
	exclude := make([]protocol.CredentialDescriptor, 0, len(u.creds))
	for _, c := range u.creds {
		exclude = append(exclude, c.Descriptor())
	}
	creation, sess, err := s.WebAuthn.BeginRegistration(u,
		webauthn.WithExclusions(exclude),
		webauthn.WithConveyancePreference(protocol.PreferNoAttestation),
	)
	if err != nil {
		return "", nil, err
	}
	data, err := json.Marshal(sess)
	if err != nil {
		return "", nil, err
	}
	id := randomID("enrol-")
	expires := sess.Expires
	if expires.IsZero() {
		expires = time.Now().Add(5 * time.Minute)
	}
	if err := s.Store.SaveEnrolmentSession(ctx, store.EnrolmentSession{
		ID: id, PersonID: personID, CodeHash: codeHash, Data: data, ExpiresAt: expires,
	}); err != nil {
		return "", nil, err
	}
	return id, creation, nil
}

type enrolmentRecord struct {
	Type           string    `json:"type"`
	PersonID       string    `json:"person_id"`
	CredentialID   string    `json:"credential_id"` // base64url
	PublicKey      string    `json:"public_key"`    // base64url, COSE
	AAGUID         string    `json:"aaguid"`
	BackupEligible bool      `json:"backup_eligible"`
	EnrolledBy     string    `json:"enrolled_by"`
	RPID           string    `json:"rp_id"`
	EnrolledAt     time.Time `json:"enrolled_at"`
}

// EnrolmentKey is where a passkey's enrolment record is kept.
func EnrolmentKey(credentialID []byte) string {
	return "enrolments/" + hex.EncodeToString(credentialID) + ".json"
}

// FinishEnrolment verifies the new passkey, writes its enrolment record to
// write-once storage, then saves it and uses up the code.
func (s *Service) FinishEnrolment(ctx context.Context, personID, sessionID string, credentialJSON []byte) error {
	es, err := s.Store.GetEnrolmentSession(ctx, sessionID, personID)
	if err != nil {
		return err
	}
	var sess webauthn.SessionData
	if err := json.Unmarshal(es.Data, &sess); err != nil {
		return err
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(credentialJSON)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrVerification, err)
	}
	u, err := s.loadUser(ctx, personID)
	if err != nil {
		return err
	}
	cred, err := s.WebAuthn.CreateCredential(u, sess, parsed)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrVerification, err)
	}
	if !cred.Flags.UserVerified {
		return fmt.Errorf("%w: user verification was not performed", ErrVerification)
	}
	issuer, err := s.Store.EnrolmentCodeIssuer(ctx, personID, es.CodeHash)
	if err != nil {
		return err
	}

	record, _ := json.Marshal(enrolmentRecord{
		Type: "enrolment", PersonID: personID,
		CredentialID:   base64.RawURLEncoding.EncodeToString(cred.ID),
		PublicKey:      base64.RawURLEncoding.EncodeToString(cred.PublicKey),
		AAGUID:         hex.EncodeToString(cred.Authenticator.AAGUID),
		BackupEligible: cred.Flags.BackupEligible,
		EnrolledBy:     issuer,
		RPID:           s.WebAuthn.Config.RPID,
		EnrolledAt:     time.Now().UTC(),
	})
	if err := s.WORM.Put(ctx, EnrolmentKey(cred.ID), record, time.Now().Add(s.retention())); err != nil {
		return fmt.Errorf("write enrolment record: %w", err)
	}

	credJSON, err := json.Marshal(cred)
	if err != nil {
		return err
	}
	_, err = s.Store.CompleteEnrolment(ctx, sessionID, store.NewPasskey{
		CredentialID: cred.ID, PersonID: personID, PublicKey: cred.PublicKey, AAGUID: cred.Authenticator.AAGUID,
		BackupEligible: cred.Flags.BackupEligible, SignCount: cred.Authenticator.SignCount, Credential: credJSON,
	})
	return err
}

// ---- Confirmation (design §9, §10) ----

// RequestView is what the chat UI shows on an approval card. It always comes
// from the gateway's stored request, never from the agent.
type RequestView struct {
	ExecutionID string                        `json:"execution_id"`
	State       string                        `json:"state"`
	ServerID    string                        `json:"server_id"`
	ToolName    string                        `json:"tool_name"`
	AgentID     string                        `json:"agent_id"`
	Arguments   any                           `json:"arguments"`
	ExpiresAt   time.Time                     `json:"expires_at"`
	PublicKey   *protocol.CredentialAssertion `json:"public_key,omitempty"` // set only while confirmation is possible
	Notice      string                        `json:"notice,omitempty"`
}

// ViewRequest returns an employee's own request for the approval card. While
// the request is pending, it also issues a fresh challenge calculated from
// the stored request.
func (s *Service) ViewRequest(ctx context.Context, personID, executionID string) (*RequestView, error) {
	e, err := s.Store.GetExecution(ctx, executionID)
	if errors.Is(err, store.ErrNotFound) || (err == nil && e.EmployeeID != personID) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	args, err := request.EnvelopeArguments(e.Request)
	if err != nil {
		return nil, err
	}
	parsed, err := request.ParseArguments(args)
	if err != nil {
		return nil, err
	}
	view := &RequestView{
		ExecutionID: e.ID, State: string(e.State), ServerID: e.ServerID, ToolName: e.ToolName,
		AgentID: e.AgentID, Arguments: request.Display(parsed), ExpiresAt: e.ExpiresAt,
	}
	if e.State != state.Pending {
		return view, nil
	}
	if time.Now().After(e.ExpiresAt) {
		view.State = string(state.Expired)
		return view, nil
	}

	u, err := s.loadUser(ctx, personID)
	if err != nil {
		return nil, err
	}
	if len(u.creds) == 0 {
		view.Notice = ErrNoPasskey.Error() + ". Ask a user admin for an enrolment code."
		return view, nil
	}
	nonce, err := challenge.NewNonce()
	if err != nil {
		return nil, err
	}
	chal, err := challenge.Compute(challenge.Input{ExecutionID: e.ID, Request: e.Request, Expiry: e.ExpiresAt, Nonce: nonce})
	if err != nil {
		return nil, err
	}
	assertion, sess, err := s.WebAuthn.BeginLogin(u,
		webauthn.WithChallenge(chal),
		webauthn.WithUserVerification(protocol.VerificationRequired),
	)
	if err != nil {
		return nil, err
	}
	ttl := s.ChallengeTTL
	if ttl == 0 {
		ttl = 5 * time.Minute
	}
	expires := time.Now().Add(ttl)
	if e.ExpiresAt.Before(expires) {
		expires = e.ExpiresAt
	}
	sess.Expires = expires
	sessJSON, err := json.Marshal(sess)
	if err != nil {
		return nil, err
	}
	if err := s.Store.SaveChallenge(ctx, store.Challenge{
		Challenge: chal, ExecutionID: e.ID, PersonID: personID, Nonce: nonce, ExpiresAt: expires, Session: sessJSON,
	}); err != nil {
		return nil, err
	}
	view.PublicKey = assertion
	return view, nil
}

// Reject rejects an employee's own pending request. No passkey is needed.
func (s *Service) Reject(ctx context.Context, personID, executionID string) error {
	err := s.Store.Reject(ctx, executionID, personID)
	if errors.Is(err, store.ErrConflict) {
		return ErrNotPending
	}
	return err
}

type confirmationRecord struct {
	Type              string    `json:"type"`
	ExecutionID       string    `json:"execution_id"`
	PersonID          string    `json:"person_id"`
	AgentID           string    `json:"agent_id"`
	Request           string    `json:"request"`        // exact stored request bytes, base64url
	ExpiresAtMillis   int64     `json:"expires_at_ms"`  // as hashed into the challenge
	Nonce             string    `json:"nonce"`          // base64url
	Challenge         string    `json:"challenge"`      // base64url
	CredentialID      string    `json:"credential_id"`  // base64url
	EnrolmentRecord   string    `json:"enrolment_record"`
	ClientDataJSON    string    `json:"client_data_json"`   // base64url
	AuthenticatorData string    `json:"authenticator_data"` // base64url
	Signature         string    `json:"signature"`          // base64url
	RPID              string    `json:"rp_id"`
	Origin            string    `json:"origin"`
	ConfirmedAt       time.Time `json:"confirmed_at"`
}

// ConfirmationKey is where a request's confirmation evidence is kept.
func ConfirmationKey(executionID string) string { return "confirmations/" + executionID + ".json" }

// SubmitApproval verifies a passkey confirmation and, if valid, records it.
// It implements gateway.Approver.
func (s *Service) SubmitApproval(ctx context.Context, id auth.Identity, executionID string, credential json.RawMessage) (*store.Execution, error) {
	parsed, err := protocol.ParseCredentialRequestResponseBytes(credential)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrVerification, err)
	}
	chal, err := base64.RawURLEncoding.DecodeString(parsed.Response.CollectedClientData.Challenge)
	if err != nil {
		return nil, fmt.Errorf("%w: unreadable challenge", ErrVerification)
	}
	c, err := s.Store.GetChallenge(ctx, chal)
	if err != nil || c.ExecutionID != executionID || c.PersonID != id.EmployeeID {
		return nil, fmt.Errorf("%w: challenge is unknown, used, expired or for another request", ErrVerification)
	}
	e, err := s.Store.GetExecution(ctx, executionID)
	if err != nil {
		return nil, err
	}
	if e.EmployeeID != id.EmployeeID || e.AgentID != id.AgentID {
		return nil, ErrNotFound
	}
	// The challenge must still match the stored request exactly.
	expected, err := challenge.Compute(challenge.Input{ExecutionID: e.ID, Request: e.Request, Expiry: e.ExpiresAt, Nonce: c.Nonce})
	if err != nil || !bytes.Equal(expected, chal) {
		return nil, fmt.Errorf("%w: the stored request no longer matches the challenge", ErrVerification)
	}

	u, err := s.loadUser(ctx, id.EmployeeID)
	if err != nil {
		return nil, err
	}
	var sess webauthn.SessionData
	if err := json.Unmarshal(c.Session, &sess); err != nil {
		return nil, err
	}
	cred, err := s.WebAuthn.ValidateLogin(u, sess, parsed)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrVerification, err)
	}
	if !parsed.Response.AuthenticatorData.Flags.HasUserVerified() {
		return nil, fmt.Errorf("%w: user verification was not performed", ErrVerification)
	}

	enc := base64.RawURLEncoding.EncodeToString
	raw := parsed.Raw.AssertionResponse
	record, _ := json.Marshal(confirmationRecord{
		Type: "confirmation", ExecutionID: e.ID, PersonID: id.EmployeeID, AgentID: e.AgentID,
		Request: enc(e.Request), ExpiresAtMillis: e.ExpiresAt.UnixMilli(), Nonce: enc(c.Nonce), Challenge: enc(chal),
		CredentialID: enc(cred.ID), EnrolmentRecord: EnrolmentKey(cred.ID),
		ClientDataJSON: enc(raw.ClientDataJSON), AuthenticatorData: enc(raw.AuthenticatorData), Signature: enc(raw.Signature),
		RPID: s.WebAuthn.Config.RPID, Origin: parsed.Response.CollectedClientData.Origin, ConfirmedAt: time.Now().UTC(),
	})
	until := time.Now().Add(s.retention())
	if err := s.WORM.Put(ctx, ConfirmationKey(e.ID), record, until); err != nil {
		return nil, fmt.Errorf("evidence could not be written, so nothing was approved: %w", err)
	}
	// Keep the passkey's enrolment record at least as long as this evidence.
	if err := s.WORM.ExtendRetention(ctx, EnrolmentKey(cred.ID), until); err != nil {
		return nil, fmt.Errorf("enrolment record could not be kept, so nothing was approved: %w", err)
	}

	approved, err := s.Store.Approve(ctx, store.Evidence{
		ExecutionID: e.ID, PersonID: id.EmployeeID, CredentialID: cred.ID, Challenge: chal, Nonce: c.Nonce,
		ClientDataJSON: raw.ClientDataJSON, AuthenticatorData: raw.AuthenticatorData, Signature: raw.Signature,
		RPID: s.WebAuthn.Config.RPID, Origin: parsed.Response.CollectedClientData.Origin,
		WORMObjectKey: ConfirmationKey(e.ID), NewSignCount: cred.Authenticator.SignCount,
	})
	if err != nil {
		return nil, err
	}
	if s.OnApproved != nil {
		s.OnApproved(approved)
	}
	return approved, nil
}

func randomID(prefix string) string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return prefix + hex.EncodeToString(b)
}
