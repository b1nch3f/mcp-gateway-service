// Package upstream calls tools on MCP servers over Streamable HTTP.
//
// Each call opens a session, calls one tool and closes the session. It never
// retries: once a tools/call request may have reached the server, any error
// is reported as an unclear outcome, so the caller can mark it UNKNOWN
// instead of sending it again (design §11).
package upstream

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/http/httptrace"
	"strings"
	"sync/atomic"

	"mcp-gateway-service/internal/mcpproto"
)

const maxResponseBytes = 4 << 20

var (
	// ErrNotSent means the tools/call request certainly did not reach the
	// server, so the tool did not run.
	ErrNotSent = errors.New("request not sent")
	// ErrUnclear means the request may have reached the server; whether the
	// tool ran is unknown.
	ErrUnclear = errors.New("outcome unclear")
)

// Client calls MCP servers.
type Client struct {
	HTTP            *http.Client
	ProtocolVersion string
	ClientName      string
	nextID          atomic.Int64
}

// New returns a client. The http.Client should have no automatic retries;
// Go's default client does not retry requests that were already written.
func New(h *http.Client) *Client {
	return &Client{HTTP: h, ProtocolVersion: mcpproto.SupportedVersions[0], ClientName: "mcp-gateway"}
}

// CallTool calls one tool and returns its raw result object.
//
// Errors wrap ErrNotSent when the tool certainly did not run, and ErrUnclear
// otherwise.
func (c *Client) CallTool(ctx context.Context, url, name string, args json.RawMessage, meta map[string]any) (json.RawMessage, error) {
	session, err := c.initialize(ctx, url)
	if err != nil {
		return nil, fmt.Errorf("%w: initialize: %v", ErrNotSent, err)
	}
	defer c.closeSession(url, session)

	if len(args) == 0 {
		args = json.RawMessage(`{}`)
	}
	params := mcpproto.CallToolParams{Name: name, Arguments: args, Meta: meta}

	var written atomic.Bool
	traced := httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		WroteRequest: func(httptrace.WroteRequestInfo) { written.Store(true) },
	})
	result, err := c.rpc(traced, url, session, "tools/call", params)
	if err != nil {
		if !written.Load() {
			return nil, fmt.Errorf("%w: %v", ErrNotSent, err)
		}
		return nil, fmt.Errorf("%w: %v", ErrUnclear, err)
	}
	return result, nil
}

func (c *Client) initialize(ctx context.Context, url string) (string, error) {
	params := map[string]any{
		"protocolVersion": c.ProtocolVersion,
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": c.ClientName, "version": "0.1.0"},
	}
	id := c.nextID.Add(1)
	resp, err := c.post(ctx, url, "", request(id, "initialize", params))
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if _, err := readResult(resp, id); err != nil {
		return "", err
	}
	session := resp.Header.Get("Mcp-Session-Id")

	note, _ := json.Marshal(mcpproto.Request{JSONRPC: "2.0", Method: "notifications/initialized"})
	nresp, err := c.post(ctx, url, session, note)
	if err != nil {
		return "", err
	}
	io.Copy(io.Discard, io.LimitReader(nresp.Body, maxResponseBytes)) //nolint:errcheck
	nresp.Body.Close()
	if nresp.StatusCode >= 300 {
		return "", fmt.Errorf("initialized notification: HTTP %d", nresp.StatusCode)
	}
	return session, nil
}

func (c *Client) rpc(ctx context.Context, url, session, method string, params any) (json.RawMessage, error) {
	id := c.nextID.Add(1)
	resp, err := c.post(ctx, url, session, request(id, method, params))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return readResult(resp, id)
}

func (c *Client) closeSession(url, session string) {
	if session == "" {
		return
	}
	req, err := http.NewRequest(http.MethodDelete, url, nil)
	if err != nil {
		return
	}
	req.Header.Set("Mcp-Session-Id", session)
	req.Header.Set("MCP-Protocol-Version", c.ProtocolVersion)
	if resp, err := c.HTTP.Do(req); err == nil {
		resp.Body.Close()
	}
}

func request(id int64, method string, params any) []byte {
	p, _ := json.Marshal(params)
	b, _ := json.Marshal(mcpproto.Request{JSONRPC: "2.0", ID: json.RawMessage(fmt.Sprint(id)), Method: method, Params: p})
	return b
}

func (c *Client) post(ctx context.Context, url, session string, body []byte) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("MCP-Protocol-Version", c.ProtocolVersion)
	if session != "" {
		req.Header.Set("Mcp-Session-Id", session)
	}
	return c.HTTP.Do(req)
}

// readResult reads the response to request id, as JSON or as a stream of
// server-sent events.
func readResult(resp *http.Response, id int64) (json.RawMessage, error) {
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	mediaType, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	body := io.LimitReader(resp.Body, maxResponseBytes)

	switch mediaType {
	case "application/json":
		raw, err := io.ReadAll(body)
		if err != nil {
			return nil, err
		}
		return matchResponse(raw, id)
	case "text/event-stream":
		return readSSE(body, id)
	default:
		return nil, fmt.Errorf("unexpected content type %q", mediaType)
	}
}

func readSSE(r io.Reader, id int64) (json.RawMessage, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), maxResponseBytes)
	var data strings.Builder
	flush := func() (json.RawMessage, bool, error) {
		if data.Len() == 0 {
			return nil, false, nil
		}
		msg := data.String()
		data.Reset()
		res, err := matchResponse([]byte(msg), id)
		if errors.Is(err, errOtherMessage) {
			return nil, false, nil // a notification or another request; keep reading
		}
		return res, true, err
	}
	for sc.Scan() {
		line := sc.Text()
		switch {
		case line == "":
			if res, done, err := flush(); done {
				return res, err
			}
		case strings.HasPrefix(line, "data:"):
			if data.Len() > 0 {
				data.WriteByte('\n')
			}
			data.WriteString(strings.TrimPrefix(strings.TrimPrefix(line, "data:"), " "))
		}
	}
	if res, done, err := flush(); done {
		return res, err
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return nil, errors.New("event stream ended without a response")
}

var errOtherMessage = errors.New("not the response being waited for")

func matchResponse(raw []byte, id int64) (json.RawMessage, error) {
	var msg struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
		Result json.RawMessage `json:"result"`
		Error  *mcpproto.Error `json:"error"`
	}
	if err := json.Unmarshal(raw, &msg); err != nil {
		return nil, fmt.Errorf("invalid JSON-RPC message: %v", err)
	}
	if msg.Method != "" || string(msg.ID) != fmt.Sprint(id) {
		return nil, errOtherMessage
	}
	if msg.Error != nil {
		return nil, fmt.Errorf("JSON-RPC error %d: %s", msg.Error.Code, msg.Error.Message)
	}
	if len(msg.Result) == 0 {
		return nil, errors.New("response has no result")
	}
	return msg.Result, nil
}
