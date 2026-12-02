package request

import (
	"encoding/json"
	"fmt"
	"strings"
	"unicode"
)

// Display returns a copy of a parsed value that is safe to show to an
// employee. Every string has its invisible and text-reordering characters
// replaced with a visible marker such as "⟨U+202E⟩", so that what the employee
// reads matches what will run. Numbers keep their exact text.
func Display(v any) any {
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, val := range t {
			out[VisibleString(k)] = Display(val)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, val := range t {
			out[i] = Display(val)
		}
		return out
	case string:
		return VisibleString(t)
	case json.Number:
		return t.String()
	default:
		return t
	}
}

// VisibleString replaces characters that are invisible or change how text is
// displayed. It covers control characters, Unicode format characters (which
// include zero-width characters and bidirectional overrides), line and
// paragraph separators, and private-use characters.
func VisibleString(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if needsMarker(r) {
			fmt.Fprintf(&b, "⟨U+%04X⟩", r)
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func needsMarker(r rune) bool {
	switch {
	case r == ' ' || r == ' ':
		return true
	case unicode.IsControl(r):
		return true
	case unicode.Is(unicode.Cf, r): // format: zero-width, bidi controls, etc.
		return true
	case unicode.Is(unicode.Co, r): // private use
		return true
	case r == unicode.ReplacementChar:
		return true
	}
	return false
}
