package pii

import (
	"encoding/json"
	"testing"
)

func kinds(fs []Finding) map[Kind]bool {
	m := map[Kind]bool{}
	for _, f := range fs {
		m[f.Kind] = true
	}
	return m
}

func TestScanFindsEachKind(t *testing.T) {
	cases := map[Kind]string{
		Card:    "4111 1111 1111 1111",   // Luhn-valid test card
		Aadhaar: "2345 6789 0124",        // Verhoeff-valid test number
		SSN:     "123-45-6789",
		PAN:     "ABCDE1234F",
		Email:   "jane.doe@example.com",
		Phone:   "+91 98765 43210",
	}
	for kind, value := range cases {
		fs := Scan(map[string]any{"field": value}, NoExemptions)
		if !kinds(fs)[kind] {
			t.Errorf("%s not detected in %q; findings: %v", kind, value, fs)
		}
	}
}

func TestScanIgnoresIdentifiers(t *testing.T) {
	clean := map[string]any{
		"device_id": "R7",
		"order_id":  "ORD-1042",
		"count":     json.Number("3"),
		"note":      "reboot after maintenance window",
		"ssn_like":  "000-12-3456", // invalid SSN area
		"card_like": "4111 1111 1111 1112", // fails Luhn
	}
	if fs := Scan(clean, NoExemptions); len(fs) != 0 {
		t.Fatalf("unexpected findings: %v", fs)
	}
}

func TestScanFindsNumbersAndNestedValues(t *testing.T) {
	v := map[string]any{
		"contact": map[string]any{
			"phones": []any{json.Number("9876543210")},
		},
	}
	fs := Scan(v, NoExemptions)
	if len(fs) != 1 || fs[0].Kind != Phone || fs[0].Path != "$.contact.phones[0]" {
		t.Fatalf("findings = %v", fs)
	}
}

func TestFindingsNeverHoldValues(t *testing.T) {
	fs := Scan(map[string]any{"email": "jane.doe@example.com"}, NoExemptions)
	for _, f := range fs {
		if f.Path == "jane.doe@example.com" || string(f.Kind) == "jane.doe@example.com" {
			t.Fatal("finding leaked the value")
		}
	}
}

func TestRedact(t *testing.T) {
	in := map[string]any{
		"summary": "Contact jane.doe@example.com or +91 98765 43210",
		"device":  "R7",
		"phone":   json.Number("9876543210"),
	}
	out, fs := Redact(in, NoExemptions)
	m := out.(map[string]any)
	if m["summary"] != "Contact [REDACTED:email] or [REDACTED:phone]" {
		t.Fatalf("summary = %q", m["summary"])
	}
	if m["device"] != "R7" {
		t.Fatalf("device changed: %v", m["device"])
	}
	if m["phone"] != "[REDACTED:phone]" {
		t.Fatalf("phone = %v", m["phone"])
	}
	if len(fs) != 3 {
		t.Fatalf("findings = %v", fs)
	}
	// The input must not be modified.
	if in["summary"] != "Contact jane.doe@example.com or +91 98765 43210" {
		t.Fatal("Redact modified its input")
	}
}

func TestExemptionAppliesOnlyToItsFieldAndKind(t *testing.T) {
	v := map[string]any{
		"serial": "+12 3456 7890 12",          // phone-like device serial
		"owner":  []any{"+91 98765 43210"},
	}
	exempt := func(field string, kind Kind) bool {
		return field == "serial" && kind == Phone
	}
	fs := Scan(v, exempt)
	if len(fs) != 1 || fs[0].Path != "$.owner[0]" {
		t.Fatalf("findings = %v", fs)
	}
}

func TestChecksums(t *testing.T) {
	if !luhn("4111111111111111") || luhn("4111111111111112") {
		t.Error("luhn")
	}
	if !verhoeff("234567890124") || verhoeff("234567890123") {
		t.Error("verhoeff")
	}
}
