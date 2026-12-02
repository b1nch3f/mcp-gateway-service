package request

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestParseArgumentsAccepts(t *testing.T) {
	got, err := ParseArguments([]byte(`{"device_id":"R7","count":1,"nested":{"list":[1,"a",null,true]}}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got["device_id"] != "R7" {
		t.Fatalf("device_id = %v", got["device_id"])
	}
	if n, ok := got["count"].(json.Number); !ok || n.String() != "1" {
		t.Fatalf("count = %#v, want json.Number 1", got["count"])
	}
}

func TestParseArgumentsPreservesLargeNumbers(t *testing.T) {
	// 2^53 + 1 cannot be represented exactly as float64.
	got, err := ParseArguments([]byte(`{"amount":9007199254740993,"price":4800.10}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got["amount"].(json.Number).String() != "9007199254740993" {
		t.Fatalf("amount lost precision: %v", got["amount"])
	}
	if got["price"].(json.Number).String() != "4800.10" {
		t.Fatalf("price changed: %v", got["price"])
	}
}

func TestParseArgumentsRejects(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want error
	}{
		{"duplicate top-level key", `{"device_id":"R7","device_id":"R9"}`, ErrDuplicateKey},
		{"duplicate nested key", `{"a":{"b":1,"b":2}}`, ErrDuplicateKey},
		{"not an object", `["R7"]`, ErrInvalid},
		{"trailing data", `{"a":1} {"a":2}`, ErrInvalid},
		{"invalid json", `{"a":}`, ErrInvalid},
		{"empty", ``, ErrInvalid},
		{"invalid utf8", "{\"a\":\"\xff\"}", ErrInvalid},
		{"too deep", strings.Repeat(`{"a":`, MaxDepth+2) + `1` + strings.Repeat(`}`, MaxDepth+2), ErrTooDeep},
		{"too large", `{"a":"` + strings.Repeat("x", MaxBytes) + `"}`, ErrTooLarge},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseArguments([]byte(tc.raw))
			if !errors.Is(err, tc.want) {
				t.Fatalf("error = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestVisibleString(t *testing.T) {
	cases := map[string]string{
		"R7":                 "R7",
		"R​7":           "R⟨U+200B⟩7",           // zero-width space
		"abc‮dcba":      "abc⟨U+202E⟩dcba",      // right-to-left override
		"line\nbreak":        "line⟨U+000A⟩break",    // control character
		"⁦R9⁩":     "⟨U+2066⟩R9⟨U+2069⟩",   // bidi isolates
		"ünïcödé is fine":    "ünïcödé is fine",
	}
	for in, want := range cases {
		if got := VisibleString(in); got != want {
			t.Errorf("VisibleString(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestDisplayKeepsNumbersExact(t *testing.T) {
	v, err := ParseArguments([]byte(`{"amount":4800.10,"name":"R​7"}`))
	if err != nil {
		t.Fatal(err)
	}
	d := Display(v).(map[string]any)
	if d["amount"] != "4800.10" {
		t.Fatalf("amount = %v", d["amount"])
	}
	if d["name"] != "R⟨U+200B⟩7" {
		t.Fatalf("name = %v", d["name"])
	}
}

func TestEnvelopeKeepsArgumentBytes(t *testing.T) {
	raw := []byte(`{"device_id":"R7","n":9007199254740993}`)
	env := Envelope("devices", "reboot_device", raw)
	if string(env) != `{"server_id":"devices","tool_name":"reboot_device","arguments":{"device_id":"R7","n":9007199254740993}}` {
		t.Fatalf("envelope = %s", env)
	}
	if _, err := ParseArguments(env); err != nil {
		t.Fatalf("envelope must itself be valid: %v", err)
	}
	args, err := EnvelopeArguments(env)
	if err != nil || string(args) != string(raw) {
		t.Fatalf("arguments = %s, err = %v", args, err)
	}
}
