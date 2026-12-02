// Package pii finds personal data in tool arguments and results (design §9.1).
//
// The checks are patterns, so they catch mistakes, not a determined hostile
// agent that encodes or splits data. Strict tool schemas remain the main
// control. Arguments containing personal data are denied; results are
// redacted.
package pii

import (
	"encoding/json"
	"regexp"
	"sort"
	"strings"
)

// Kind is a type of personal data.
type Kind string

const (
	Card    Kind = "card"
	Aadhaar Kind = "aadhaar"
	SSN     Kind = "ssn"
	PAN     Kind = "pan"
	Email   Kind = "email"
	Phone   Kind = "phone"
)

// Finding records where personal data was found. It never holds the value.
type Finding struct {
	Kind Kind
	Path string // for example "$.contact.emails[0]"
}

// Exempt reports whether a check is turned off for a field. field is the
// path with array indexes removed, for example "contact.emails[]".
type Exempt func(field string, kind Kind) bool

// NoExemptions applies every check everywhere.
func NoExemptions(string, Kind) bool { return false }

type detector struct {
	kind    Kind
	pattern *regexp.Regexp
	valid   func(match string) bool
}

// Detectors run in this order. Each replaces its matches with a marker that
// contains no digits, so later, looser patterns cannot match the same text.
var detectors = []detector{
	{Card, regexp.MustCompile(`\b(?:\d[ -]?){12,18}\d\b`), validCard},
	{Aadhaar, regexp.MustCompile(`\b[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}\b`), validAadhaar},
	{SSN, regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`), validSSN},
	{PAN, regexp.MustCompile(`\b[A-Z]{5}[0-9]{4}[A-Z]\b`), nil},
	{Email, regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,}`), nil},
	{Phone, regexp.MustCompile(`\+?\d[\d ()\-]{8,}\d`), validPhone},
}

// Scan returns every finding in v without changing it.
func Scan(v any, exempt Exempt) []Finding {
	var findings []Finding
	walk(v, "$", "", exempt, &findings, false)
	return findings
}

// Redact returns a copy of v with personal data replaced by markers such as
// "[REDACTED:email]", and the findings.
func Redact(v any, exempt Exempt) (any, []Finding) {
	var findings []Finding
	out := walk(v, "$", "", exempt, &findings, true)
	return out, findings
}

func walk(v any, path, field string, exempt Exempt, findings *[]Finding, redact bool) any {
	switch t := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys) // stable order for findings
		out := make(map[string]any, len(t))
		for _, k := range keys {
			out[k] = walk(t[k], path+"."+k, joinField(field, k), exempt, findings, redact)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, val := range t {
			out[i] = walk(val, path+"["+itoa(i)+"]", field+"[]", exempt, findings, redact)
		}
		return out
	case string:
		return scanString(t, path, field, exempt, findings, redact, t)
	case json.Number:
		return scanString(t.String(), path, field, exempt, findings, redact, t)
	default:
		return t
	}
}

// scanString checks one string. If nothing is found, it returns original
// unchanged (so numbers stay numbers).
func scanString(s, path, field string, exempt Exempt, findings *[]Finding, redact bool, original any) any {
	if exempt == nil {
		exempt = NoExemptions
	}
	changed := false
	for _, d := range detectors {
		if exempt(field, d.kind) {
			continue
		}
		found := false
		s = d.pattern.ReplaceAllStringFunc(s, func(m string) string {
			if d.valid != nil && !d.valid(m) {
				return m
			}
			found = true
			return "[REDACTED:" + string(d.kind) + "]"
		})
		if found {
			changed = true
			*findings = append(*findings, Finding{Kind: d.kind, Path: path})
		}
	}
	if redact && changed {
		return s
	}
	return original
}

func joinField(field, key string) string {
	if field == "" {
		return key
	}
	return field + "." + key
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b [20]byte
	n := len(b)
	for i > 0 {
		n--
		b[n] = byte('0' + i%10)
		i /= 10
	}
	return string(b[n:])
}

func digitsOf(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func validCard(m string) bool {
	d := digitsOf(m)
	return len(d) >= 13 && len(d) <= 19 && luhn(d)
}

func validAadhaar(m string) bool {
	d := digitsOf(m)
	return len(d) == 12 && verhoeff(d)
}

func validSSN(m string) bool {
	parts := strings.Split(m, "-")
	if len(parts) != 3 {
		return false
	}
	area, group, serial := parts[0], parts[1], parts[2]
	if area == "000" || area == "666" || area[0] == '9' {
		return false
	}
	return group != "00" && serial != "0000"
}

func validPhone(m string) bool {
	d := digitsOf(m)
	return len(d) >= 10 && len(d) <= 15
}

func luhn(digits string) bool {
	sum := 0
	double := false
	for i := len(digits) - 1; i >= 0; i-- {
		n := int(digits[i] - '0')
		if double {
			n *= 2
			if n > 9 {
				n -= 9
			}
		}
		sum += n
		double = !double
	}
	return sum%10 == 0
}

// Verhoeff checksum tables, used by Aadhaar numbers.
var (
	verhoeffD = [10][10]int{
		{0, 1, 2, 3, 4, 5, 6, 7, 8, 9},
		{1, 2, 3, 4, 0, 6, 7, 8, 9, 5},
		{2, 3, 4, 0, 1, 7, 8, 9, 5, 6},
		{3, 4, 0, 1, 2, 8, 9, 5, 6, 7},
		{4, 0, 1, 2, 3, 9, 5, 6, 7, 8},
		{5, 9, 8, 7, 6, 0, 4, 3, 2, 1},
		{6, 5, 9, 8, 7, 1, 0, 4, 3, 2},
		{7, 6, 5, 9, 8, 2, 1, 0, 4, 3},
		{8, 7, 6, 5, 9, 3, 2, 1, 0, 4},
		{9, 8, 7, 6, 5, 4, 3, 2, 1, 0},
	}
	verhoeffP = [8][10]int{
		{0, 1, 2, 3, 4, 5, 6, 7, 8, 9},
		{1, 5, 7, 6, 2, 8, 3, 0, 9, 4},
		{5, 8, 0, 3, 7, 9, 6, 1, 4, 2},
		{8, 9, 1, 6, 0, 4, 3, 5, 2, 7},
		{9, 4, 5, 3, 1, 2, 6, 8, 7, 0},
		{4, 2, 8, 6, 5, 7, 3, 9, 0, 1},
		{2, 7, 9, 3, 8, 0, 6, 4, 1, 5},
		{7, 0, 4, 6, 9, 1, 3, 2, 5, 8},
	}
)

func verhoeff(digits string) bool {
	c := 0
	for i := 0; i < len(digits); i++ {
		n := int(digits[len(digits)-1-i] - '0')
		c = verhoeffD[c][verhoeffP[i%8][n]]
	}
	return c == 0
}
