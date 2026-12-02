// Package state defines the lifecycle of a stored request (design §11).
//
//	PENDING    -> APPROVED | REJECTED | EXPIRED | CANCELLED
//	APPROVED   -> EXECUTING | EXPIRED | CANCELLED
//	EXECUTING  -> PROCESSING | SUCCEEDED | FAILED | UNKNOWN
//	PROCESSING -> SUCCEEDED | FAILED | UNKNOWN
//
// The database enforces each change with a conditional update that succeeds
// only from the expected state. This package is the single list of which
// changes are allowed.
package state

// State is the status of a stored request.
type State string

const (
	Pending    State = "PENDING"
	Approved   State = "APPROVED"
	Rejected   State = "REJECTED"
	Expired    State = "EXPIRED"
	Cancelled  State = "CANCELLED"
	Executing  State = "EXECUTING"
	Processing State = "PROCESSING"
	Succeeded  State = "SUCCEEDED"
	Failed     State = "FAILED"
	Unknown    State = "UNKNOWN"
)

var allowed = map[State][]State{
	Pending:    {Approved, Rejected, Expired, Cancelled},
	Approved:   {Executing, Expired, Cancelled},
	Executing:  {Processing, Succeeded, Failed, Unknown},
	Processing: {Succeeded, Failed, Unknown},
}

// CanTransition reports whether a request may move from one state to another.
func CanTransition(from, to State) bool {
	for _, s := range allowed[from] {
		if s == to {
			return true
		}
	}
	return false
}

// Terminal reports whether no further change is allowed.
func (s State) Terminal() bool {
	_, hasNext := allowed[s]
	return !hasNext && s.Valid()
}

// Valid reports whether s is a known state.
func (s State) Valid() bool {
	switch s {
	case Pending, Approved, Rejected, Expired, Cancelled,
		Executing, Processing, Succeeded, Failed, Unknown:
		return true
	}
	return false
}

// Dispatched reports whether the request may already have been sent to the
// MCP server. Such a request must never be sent again.
func (s State) Dispatched() bool {
	switch s {
	case Executing, Processing, Succeeded, Failed, Unknown:
		return true
	}
	return false
}
