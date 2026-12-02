package store

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"sync"
	"testing"
	"time"

	"mcp-gateway-service/internal/state"
)

// These tests need PostgreSQL. Set GATEWAY_TEST_DATABASE_URL, for example:
//
//	kubectl -n mcp-gateway-dev port-forward svc/postgres 55432:5432
//	GATEWAY_TEST_DATABASE_URL=postgres://gateway:gateway-dev@localhost:55432/gateway go test ./internal/store/
func openTestStore(t *testing.T) *Store {
	t.Helper()
	url := os.Getenv("GATEWAY_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("GATEWAY_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	s, err := Open(ctx, url)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(s.Close)
	return s
}

func randomID(prefix string) string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return prefix + hex.EncodeToString(b)
}

type fixture struct {
	employee   string
	credential []byte
}

func seedPerson(t *testing.T, s *Store, role string) fixture {
	t.Helper()
	ctx := context.Background()
	f := fixture{employee: randomID("emp-"), credential: []byte(randomID("cred-"))}
	if _, err := s.pool.Exec(ctx, `INSERT INTO people (person_id, display_name, role) VALUES ($1, 'Test', $2)`, f.employee, role); err != nil {
		t.Fatal(err)
	}
	if _, err := s.pool.Exec(ctx, `INSERT INTO passkeys (credential_id, person_id, public_key, enrolled_by)
		VALUES ($1, $2, '\x00', 'test-admin')`, f.credential, f.employee); err != nil {
		t.Fatal(err)
	}
	return f
}

func newPending(t *testing.T, s *Store, employee string, expiresIn time.Duration) *Execution {
	t.Helper()
	e := &Execution{
		ID:         randomID("ex-"),
		ServerID:   "devices",
		ToolName:   "reboot_device",
		AgentID:    "chat-agent",
		EmployeeID: employee,
		Request:    []byte(`{"server_id":"devices","tool_name":"reboot_device","arguments":{"device_id":"R7"}}`),
		State:      state.Pending,
		ExpiresAt:  time.Now().Add(expiresIn),
	}
	if err := s.CreateExecution(context.Background(), e, Audit{}); err != nil {
		t.Fatal(err)
	}
	return e
}

func issueChallenge(t *testing.T, s *Store, e *Execution, person string) []byte {
	t.Helper()
	c := []byte(randomID("chal-"))
	if err := s.SaveChallenge(context.Background(), Challenge{
		Challenge: c, ExecutionID: e.ID, PersonID: person, Nonce: []byte("nonce"), ExpiresAt: time.Now().Add(time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	return c
}

func evidence(e *Execution, f fixture, challenge []byte) Evidence {
	return Evidence{
		ExecutionID: e.ID, PersonID: f.employee, CredentialID: f.credential, Challenge: challenge,
		Nonce: []byte("nonce"), ClientDataJSON: []byte("{}"), AuthenticatorData: []byte{1}, Signature: []byte{2},
		RPID: "localhost", Origin: "http://localhost", WORMObjectKey: "evidence/" + e.ID,
	}
}

func TestApproveThenClaimOnce(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	f := seedPerson(t, s, "EMPLOYEE")
	e := newPending(t, s, f.employee, time.Minute)
	c := issueChallenge(t, s, e, f.employee)

	approved, err := s.Approve(ctx, evidence(e, f, c))
	if err != nil {
		t.Fatalf("approve: %v", err)
	}
	if approved.State != state.Approved || approved.StartBy == nil {
		t.Fatalf("approved = %+v", approved)
	}

	// The same challenge cannot be used again.
	if _, err := s.Approve(ctx, evidence(e, f, c)); !errors.Is(err, ErrConflict) {
		t.Fatalf("second approve err = %v, want ErrConflict", err)
	}

	// Many workers race to claim; exactly one wins.
	var wins int
	var mu sync.Mutex
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := s.ClaimForDispatch(ctx, e.ID); err == nil {
				mu.Lock()
				wins++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if wins != 1 {
		t.Fatalf("%d claims succeeded, want exactly 1", wins)
	}

	if err := s.RecordOutcome(ctx, e.ID, state.Executing, state.Processing, nil, ""); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordOutcome(ctx, e.ID, state.Processing, state.Succeeded, []byte(`{"device_id":"R7","status":"online"}`), ""); err != nil {
		t.Fatal(err)
	}
	got, _ := s.GetExecution(ctx, e.ID)
	if got.State != state.Succeeded || len(got.Result) == 0 {
		t.Fatalf("final = %+v", got)
	}
}

func TestApproveRefusals(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	owner := seedPerson(t, s, "EMPLOYEE")
	other := seedPerson(t, s, "EMPLOYEE")
	admin := seedPerson(t, s, "RULE_ADMIN")

	t.Run("another employee's passkey", func(t *testing.T) {
		e := newPending(t, s, owner.employee, time.Minute)
		c := issueChallenge(t, s, e, owner.employee)
		ev := evidence(e, owner, c)
		ev.CredentialID = other.credential
		if _, err := s.Approve(ctx, ev); !errors.Is(err, ErrConflict) {
			t.Fatalf("err = %v", err)
		}
	})

	t.Run("challenge for another request", func(t *testing.T) {
		e1 := newPending(t, s, owner.employee, time.Minute)
		e2 := newPending(t, s, owner.employee, time.Minute)
		c := issueChallenge(t, s, e1, owner.employee)
		if _, err := s.Approve(ctx, evidence(e2, owner, c)); !errors.Is(err, ErrConflict) {
			t.Fatalf("err = %v", err)
		}
	})

	t.Run("admin cannot confirm", func(t *testing.T) {
		e := newPending(t, s, admin.employee, time.Minute)
		c := issueChallenge(t, s, e, admin.employee)
		if _, err := s.Approve(ctx, evidence(e, admin, c)); !errors.Is(err, ErrConflict) {
			t.Fatalf("err = %v", err)
		}
	})

	t.Run("expired request", func(t *testing.T) {
		e := newPending(t, s, owner.employee, -time.Second)
		c := issueChallenge(t, s, e, owner.employee)
		if _, err := s.Approve(ctx, evidence(e, owner, c)); !errors.Is(err, ErrConflict) {
			t.Fatalf("err = %v", err)
		}
	})

	t.Run("revoked passkey", func(t *testing.T) {
		f := seedPerson(t, s, "EMPLOYEE")
		if _, err := s.pool.Exec(ctx, `UPDATE passkeys SET revoked_at = now() WHERE credential_id = $1`, f.credential); err != nil {
			t.Fatal(err)
		}
		e := newPending(t, s, f.employee, time.Minute)
		c := issueChallenge(t, s, e, f.employee)
		if _, err := s.Approve(ctx, evidence(e, f, c)); !errors.Is(err, ErrConflict) {
			t.Fatalf("err = %v", err)
		}
	})

	t.Run("failed approval leaves request unchanged", func(t *testing.T) {
		e := newPending(t, s, owner.employee, time.Minute)
		c := issueChallenge(t, s, e, owner.employee)
		ev := evidence(e, owner, c)
		ev.CredentialID = other.credential
		_, _ = s.Approve(ctx, ev)
		got, _ := s.GetExecution(ctx, e.ID)
		if got.State != state.Pending {
			t.Fatalf("state = %s, want PENDING", got.State)
		}
		// The challenge was not consumed either, so the owner can still confirm.
		if _, err := s.Approve(ctx, evidence(e, owner, c)); err != nil {
			t.Fatalf("owner approve after failed attempt: %v", err)
		}
	})
}

func TestExpiredRequestsNeverRun(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	f := seedPerson(t, s, "EMPLOYEE")
	e := newPending(t, s, f.employee, -time.Second)

	if _, err := s.ExpireDue(ctx); err != nil {
		t.Fatal(err)
	}
	got, _ := s.GetExecution(ctx, e.ID)
	if got.State != state.Expired {
		t.Fatalf("state = %s, want EXPIRED", got.State)
	}
	if _, err := s.ClaimForDispatch(ctx, e.ID); !errors.Is(err, ErrConflict) {
		t.Fatalf("claim of expired request err = %v", err)
	}
}

func TestRejectOnlyByOwner(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	owner := seedPerson(t, s, "EMPLOYEE")
	other := seedPerson(t, s, "EMPLOYEE")
	e := newPending(t, s, owner.employee, time.Minute)

	if err := s.Reject(ctx, e.ID, other.employee); !errors.Is(err, ErrConflict) {
		t.Fatalf("reject by other err = %v", err)
	}
	if err := s.Reject(ctx, e.ID, owner.employee); err != nil {
		t.Fatalf("reject by owner: %v", err)
	}
	got, _ := s.GetExecution(ctx, e.ID)
	if got.State != state.Rejected {
		t.Fatalf("state = %s", got.State)
	}
}

func TestTransitionGuards(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	f := seedPerson(t, s, "EMPLOYEE")
	e := newPending(t, s, f.employee, time.Minute)

	if err := s.Transition(ctx, e.ID, state.Pending, state.Executing, Audit{}); err == nil {
		t.Fatal("PENDING -> EXECUTING must be refused")
	}
	if err := s.Transition(ctx, e.ID, state.Approved, state.Executing, Audit{}); !errors.Is(err, ErrConflict) {
		t.Fatalf("wrong from-state err = %v", err)
	}
}

func TestMarkStaleUnknown(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	f := seedPerson(t, s, "EMPLOYEE")
	e := newPending(t, s, f.employee, time.Minute)
	c := issueChallenge(t, s, e, f.employee)
	if _, err := s.Approve(ctx, evidence(e, f, c)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ClaimForDispatch(ctx, e.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.pool.Exec(ctx, `UPDATE executions SET updated_at = now() - interval '10 minutes' WHERE execution_id = $1`, e.ID); err != nil {
		t.Fatal(err)
	}
	ids, err := s.MarkStaleUnknown(ctx, 2*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, id := range ids {
		if id == e.ID {
			found = true
		}
	}
	got, _ := s.GetExecution(ctx, e.ID)
	if !found || got.State != state.Unknown {
		t.Fatalf("state = %s, ids = %v", got.State, ids)
	}
}
