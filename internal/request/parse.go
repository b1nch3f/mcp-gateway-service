// Package request parses tool-call arguments exactly once, so that the
// request the employee sees is the request that runs.
//
// The gateway stores the raw bytes it receives and forwards those same bytes.
// Parsing here only validates them and produces a value for display and
// personal data checks. It rejects anything that could be read in two
// different ways: duplicate keys, invalid UTF-8, trailing data, and numbers
// that would lose precision as float64.
package request

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"unicode/utf8"
)

const (
	// MaxBytes is the largest arguments object the gateway accepts. Larger
	// requests cannot be shown to the employee in full, so they are denied.
	MaxBytes = 64 << 10
	// MaxDepth limits nesting so parsing cannot be used to exhaust the stack.
	MaxDepth = 32
)

var (
	ErrInvalid      = errors.New("invalid arguments")
	ErrTooLarge     = errors.New("arguments too large")
	ErrTooDeep      = errors.New("arguments nested too deeply")
	ErrDuplicateKey = errors.New("duplicate key in arguments")
)

// ParseArguments validates raw JSON tool arguments and returns them as a
// generic value. Objects become map[string]any, arrays []any, numbers
// json.Number (never float64), and strings, booleans and null their Go
// equivalents. The top-level value must be a JSON object.
func ParseArguments(raw []byte) (map[string]any, error) {
	if len(raw) > MaxBytes {
		return nil, ErrTooLarge
	}
	if !utf8.Valid(raw) {
		return nil, fmt.Errorf("%w: not valid UTF-8", ErrInvalid)
	}

	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()

	v, err := parseValue(dec, 0)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: trailing data after the arguments object", ErrInvalid)
	}

	obj, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%w: arguments must be a JSON object", ErrInvalid)
	}
	return obj, nil
}

func parseValue(dec *json.Decoder, depth int) (any, error) {
	if depth > MaxDepth {
		return nil, ErrTooDeep
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
	}

	delim, isDelim := tok.(json.Delim)
	if !isDelim {
		// string, json.Number, bool or nil
		return tok, nil
	}

	switch delim {
	case '{':
		obj := map[string]any{}
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
			}
			key, ok := keyTok.(string)
			if !ok {
				return nil, fmt.Errorf("%w: object key is not a string", ErrInvalid)
			}
			if _, dup := obj[key]; dup {
				return nil, fmt.Errorf("%w: %q", ErrDuplicateKey, key)
			}
			val, err := parseValue(dec, depth+1)
			if err != nil {
				return nil, err
			}
			obj[key] = val
		}
		if _, err := dec.Token(); err != nil { // closing '}'
			return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
		}
		return obj, nil

	case '[':
		arr := []any{}
		for dec.More() {
			val, err := parseValue(dec, depth+1)
			if err != nil {
				return nil, err
			}
			arr = append(arr, val)
		}
		if _, err := dec.Token(); err != nil { // closing ']'
			return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
		}
		return arr, nil

	default:
		return nil, fmt.Errorf("%w: unexpected %q", ErrInvalid, delim)
	}
}
