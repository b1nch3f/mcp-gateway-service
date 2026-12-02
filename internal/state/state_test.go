package state

import "testing"

func TestAllowedTransitions(t *testing.T) {
	ok := [][2]State{
		{Pending, Approved}, {Pending, Rejected}, {Pending, Expired}, {Pending, Cancelled},
		{Approved, Executing}, {Approved, Expired}, {Approved, Cancelled},
		{Executing, Processing}, {Executing, Succeeded}, {Executing, Failed}, {Executing, Unknown},
		{Processing, Succeeded}, {Processing, Failed}, {Processing, Unknown},
	}
	for _, tr := range ok {
		if !CanTransition(tr[0], tr[1]) {
			t.Errorf("%s -> %s should be allowed", tr[0], tr[1])
		}
	}
}

func TestForbiddenTransitions(t *testing.T) {
	bad := [][2]State{
		{Pending, Executing},    // never run without approval
		{Expired, Approved},     // expiry is never extended
		{Rejected, Approved},    // a rejection is final
		{Executing, Executing},  // never claimed twice
		{Unknown, Executing},    // never retried automatically
		{Failed, Executing},     // never retried automatically
		{Processing, Executing}, // never sent again
		{Succeeded, Pending},
		{Approved, Pending},
	}
	for _, tr := range bad {
		if CanTransition(tr[0], tr[1]) {
			t.Errorf("%s -> %s must not be allowed", tr[0], tr[1])
		}
	}
}

func TestTerminalAndDispatched(t *testing.T) {
	for _, s := range []State{Rejected, Expired, Cancelled, Succeeded, Failed, Unknown} {
		if !s.Terminal() {
			t.Errorf("%s should be terminal", s)
		}
	}
	for _, s := range []State{Pending, Approved, Executing, Processing} {
		if s.Terminal() {
			t.Errorf("%s should not be terminal", s)
		}
	}
	if State("BOGUS").Terminal() {
		t.Error("unknown state must not be terminal")
	}
	for _, s := range []State{Executing, Processing, Succeeded, Failed, Unknown} {
		if !s.Dispatched() {
			t.Errorf("%s should count as dispatched", s)
		}
	}
	for _, s := range []State{Pending, Approved, Rejected, Expired, Cancelled} {
		if s.Dispatched() {
			t.Errorf("%s should not count as dispatched", s)
		}
	}
}
