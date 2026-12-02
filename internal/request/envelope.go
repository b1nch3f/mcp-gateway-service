package request

import "encoding/json"

// Envelope builds the exact bytes the gateway stores, shows and hashes for a
// request: {"server_id":...,"tool_name":...,"arguments":<raw arguments>}.
// The arguments are included byte for byte as received (already validated by
// ParseArguments), so what is stored is what is sent.
func Envelope(serverID, toolName string, rawArgs []byte) []byte {
	sid, _ := json.Marshal(serverID)
	tool, _ := json.Marshal(toolName)
	out := make([]byte, 0, len(rawArgs)+len(sid)+len(tool)+48)
	out = append(out, `{"server_id":`...)
	out = append(out, sid...)
	out = append(out, `,"tool_name":`...)
	out = append(out, tool...)
	out = append(out, `,"arguments":`...)
	out = append(out, rawArgs...)
	out = append(out, '}')
	return out
}

// EnvelopeArguments returns the raw arguments from an envelope built by
// Envelope.
func EnvelopeArguments(envelope []byte) (json.RawMessage, error) {
	var e struct {
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(envelope, &e); err != nil {
		return nil, err
	}
	return e.Arguments, nil
}
