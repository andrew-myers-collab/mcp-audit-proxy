// Package proxy holds the HTTP handler that applies the policy, forwards allowed calls, and logs every call.
package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"mime"
	"net"
	"net/http"
	"time"

	"mcp-audit-proxy/internal/auditlog"
	"mcp-audit-proxy/internal/config"
	"mcp-audit-proxy/internal/redact"
	"mcp-audit-proxy/internal/sse"
)

// JSON-RPC error codes that the proxy sends.
const (
	codeParse    = -32700
	codeInvalid  = -32600
	codeMethod   = -32601
	codeTool     = -32001
	codeLimit    = -32002
	codeUpstream = -32003
)

// Handler applies the rules PRX001 to PRX008 and writes one log record per POST.
type Handler struct {
	cfg     *config.Config
	methods map[string]bool
	tools   map[string]bool
	origins map[string]bool
	red     *redact.Redactor
	log     *auditlog.Logger
	client  *http.Client
	// Now is the clock. Tests set a fixed clock.
	Now func() time.Time
}

// New makes a Handler for a checked config.
func New(cfg *config.Config, lg *auditlog.Logger) (*Handler, error) {
	red, err := redact.New(cfg.RedactKeys, cfg.ExtraPatterns)
	if err != nil {
		return nil, err
	}
	return &Handler{
		cfg:     cfg,
		methods: set(cfg.AllowMethods),
		tools:   set(cfg.AllowTools),
		origins: set(cfg.AllowedOrigins),
		red:     red,
		log:     lg,
		client: &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}},
		Now: time.Now,
	}, nil
}

// reply is the answer to the client. The handler logs first, then writes it.
type reply struct {
	status int
	header http.Header
	body   []byte
}

// message is the part of a JSON-RPC request that the proxy needs.
type message struct {
	method string
	id     json.RawMessage // nil for a notification
	params json.RawMessage
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != h.cfg.Path {
		http.NotFound(w, r)
		return
	}
	start := h.Now()
	rec := auditlog.Record{Time: auditlog.FormatTime(start), Client: clientIP(r.RemoteAddr), Decision: "blocked"}
	rep := h.handle(w, r, &rec)
	rec.HTTPStatus = rep.status
	rec.DurationMS = h.Now().Sub(start).Milliseconds()
	if _, err := h.log.Append(rec); err != nil {
		log.Printf("audit log append failed: %v", err)
		http.Error(w, "audit log write failed", http.StatusInternalServerError)
		return
	}
	for k, v := range rep.header {
		w.Header()[k] = v
	}
	w.WriteHeader(rep.status)
	w.Write(rep.body)
}

func (h *Handler) handle(w http.ResponseWriter, r *http.Request, rec *auditlog.Record) reply {
	if r.Method != http.MethodPost {
		rec.Rule = "PRX001"
		rep := textReply(http.StatusMethodNotAllowed, "method not allowed")
		rep.header.Set("Allow", "POST")
		return rep
	}
	if o := r.Header.Get("Origin"); o != "" && !h.origins[o] {
		rec.Rule = "PRX002"
		return textReply(http.StatusForbidden, "origin not allowed")
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, h.cfg.MaxBodyBytes))
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			rec.Rule = "PRX003"
			return textReply(http.StatusRequestEntityTooLarge, "body too large")
		}
		rec.Rule = "PRX004"
		return errReply(http.StatusBadRequest, nil, codeParse, "cannot read body", nil)
	}
	msg, code, why := parse(body)
	if msg == nil {
		rec.Rule = "PRX004"
		return errReply(http.StatusBadRequest, nil, code, why, nil)
	}
	rec.Method, rec.ID = msg.method, msg.id
	isCall := msg.method == "tools/call"
	args := msg.params
	if isCall {
		var p struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		_ = json.Unmarshal(msg.params, &p)
		rec.Tool, args = p.Name, p.Arguments
	}
	rec.Args = h.redactRaw(args)
	if !h.methods[msg.method] {
		rec.Rule = "PRX005"
		return errReply(http.StatusOK, msg.id, codeMethod, "method not allowed by proxy", nil)
	}
	if isCall && !h.tools[rec.Tool] {
		rec.Rule = "PRX006"
		return errReply(http.StatusOK, msg.id, codeTool, "tool not allowed by proxy", nil)
	}
	if isCall {
		if limit := h.overLimit(args); limit != "" {
			rec.Rule = "PRX007"
			return errReply(http.StatusOK, msg.id, codeLimit, "argument limit exceeded: "+limit, map[string]string{"limit": limit})
		}
	}
	return h.forward(r, body, msg, rec)
}

// parse checks that body is one JSON-RPC 2.0 request or notification (rule PRX004).
func parse(body []byte) (*message, int, string) {
	if !json.Valid(body) {
		return nil, codeParse, "parse error"
	}
	if t := bytes.TrimLeft(body, " \t\r\n"); len(t) > 0 && t[0] == '[' {
		return nil, codeInvalid, "batch requests are not supported"
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(body, &fields) != nil || fields == nil {
		return nil, codeInvalid, "request must be a JSON object"
	}
	var version, method string
	if json.Unmarshal(fields["jsonrpc"], &version) != nil || version != "2.0" {
		return nil, codeInvalid, `jsonrpc must be "2.0"`
	}
	if json.Unmarshal(fields["method"], &method) != nil || method == "" {
		return nil, codeInvalid, "method must be a non-empty string"
	}
	m := &message{method: method, params: fields["params"]}
	if raw, ok := fields["id"]; ok {
		id, err := auditlog.Canonical(raw)
		if err != nil || !(id[0] == '"' || id[0] == '-' || (id[0] >= '0' && id[0] <= '9')) {
			return nil, codeInvalid, "id must be a string or a number"
		}
		m.id = id
	}
	return m, 0, ""
}

// overLimit returns the name of the first limit that the arguments break (rule PRX007), or "".
func (h *Handler) overLimit(args json.RawMessage) string {
	if len(args) == 0 {
		return ""
	}
	var buf bytes.Buffer
	if err := json.Compact(&buf, args); err != nil || buf.Len() > h.cfg.MaxArgBytes {
		return "max_arg_bytes"
	}
	v, err := redact.Decode(args)
	if err != nil {
		return "max_depth"
	}
	depth, longest := measure(v)
	if depth > h.cfg.MaxDepth {
		return "max_depth"
	}
	if longest > h.cfg.MaxStringBytes {
		return "max_string_bytes"
	}
	return ""
}

// measure returns the container nesting depth of v and the byte length of its longest string.
func measure(v any) (depth, longest int) {
	switch t := v.(type) {
	case string:
		return 0, len(t)
	case map[string]any:
		for k, e := range t {
			d, l := measure(e)
			depth, longest = max(depth, d), max(longest, l, len(k))
		}
		return depth + 1, longest
	case []any:
		for _, e := range t {
			d, l := measure(e)
			depth, longest = max(depth, d), max(longest, l)
		}
		return depth + 1, longest
	}
	return 0, 0
}

// forward sends the request upstream and builds the reply (rules 8 to 11).
func (h *Handler) forward(r *http.Request, body []byte, msg *message, rec *auditlog.Record) reply {
	ctx, cancel := context.WithTimeout(r.Context(), time.Duration(h.cfg.UpstreamTimeoutMS)*time.Millisecond)
	defer cancel()
	up, err := http.NewRequestWithContext(ctx, http.MethodPost, h.cfg.Upstream, bytes.NewReader(body))
	if err != nil {
		return upstreamFail(rec, msg.id)
	}
	for _, k := range []string{"Content-Type", "Accept", "MCP-Protocol-Version", "Mcp-Session-Id", "Authorization"} {
		if v := r.Header.Values(k); len(v) > 0 {
			up.Header[http.CanonicalHeaderKey(k)] = v
		}
	}
	if up.Header.Get("Accept") == "" {
		up.Header.Set("Accept", "application/json, text/event-stream")
	}
	if up.Header.Get("Content-Type") == "" {
		up.Header.Set("Content-Type", "application/json")
	}
	resp, err := h.client.Do(up)
	if err != nil {
		return upstreamFail(rec, msg.id)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return upstreamFail(rec, msg.id)
	}
	header := http.Header{}
	for _, k := range []string{"Mcp-Session-Id", "MCP-Protocol-Version"} {
		if v := resp.Header.Get(k); v != "" {
			header.Set(k, v)
		}
	}
	if msg.id == nil {
		rec.Decision = "forwarded"
		return reply{status: resp.StatusCode, header: header}
	}
	var out []byte
	if mt, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type")); mt == "text/event-stream" {
		out, rec.DroppedStreamMessages, err = sse.ReadResponse(resp.Body, msg.id)
	} else {
		out, err = io.ReadAll(resp.Body)
	}
	if err != nil {
		return upstreamFail(rec, msg.id)
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(out, &fields) != nil || fields == nil {
		return upstreamFail(rec, msg.id)
	}
	if msg.method == "tools/list" {
		if filtered, ok := h.filterTools(fields); ok {
			out = filtered
		}
	}
	rec.Decision = "forwarded"
	h.logResult(rec, fields)
	header.Set("Content-Type", "application/json")
	return reply{status: resp.StatusCode, header: header, body: out}
}

// filterTools removes tools that are not in allow_tools from a tools/list reply (rule 11).
// It changes fields in place and returns the new reply body.
func (h *Handler) filterTools(fields map[string]json.RawMessage) ([]byte, bool) {
	var result map[string]json.RawMessage
	if json.Unmarshal(fields["result"], &result) != nil || result == nil {
		return nil, false
	}
	var tools []json.RawMessage
	if json.Unmarshal(result["tools"], &tools) != nil {
		return nil, false
	}
	kept := make([]json.RawMessage, 0, len(tools))
	for _, t := range tools {
		var tool struct {
			Name string `json:"name"`
		}
		if json.Unmarshal(t, &tool) == nil && h.tools[tool.Name] {
			kept = append(kept, t)
		}
	}
	var err error
	if result["tools"], err = json.Marshal(kept); err != nil {
		return nil, false
	}
	if fields["result"], err = json.Marshal(result); err != nil {
		return nil, false
	}
	out, err := json.Marshal(fields)
	if err != nil {
		return nil, false
	}
	return out, true
}

// logResult puts the redacted result (or the JSON-RPC error object) into the record.
func (h *Handler) logResult(rec *auditlog.Record, fields map[string]json.RawMessage) {
	raw, ok := fields["result"]
	if ok {
		var r struct {
			IsError bool `json:"isError"`
		}
		if json.Unmarshal(raw, &r) == nil {
			rec.IsError = r.IsError
		}
	} else {
		raw = fields["error"]
	}
	if !h.cfg.LogResults || len(raw) == 0 {
		return
	}
	red := h.redactRaw(raw)
	if len(red) > h.cfg.MaxLoggedResultBytes {
		s, err := json.Marshal(redact.Truncate(red, h.cfg.MaxLoggedResultBytes))
		if err == nil {
			rec.Result, rec.ResultTruncated = s, true
		}
		return
	}
	rec.Result = red
}

// redactRaw gives the canonical, redacted form of a JSON value for the log.
func (h *Handler) redactRaw(raw json.RawMessage) json.RawMessage {
	if len(raw) == 0 {
		return nil
	}
	out, err := h.red.JSON(raw)
	if err != nil {
		return nil
	}
	return out
}

// upstreamFail applies rule PRX008. The upstream body never goes to the client.
func upstreamFail(rec *auditlog.Record, id json.RawMessage) reply {
	rec.Decision, rec.Rule = "error", "PRX008"
	return errReply(http.StatusBadGateway, id, codeUpstream, "upstream error", nil)
}

func errReply(status int, id json.RawMessage, code int, msg string, data any) reply {
	e := map[string]any{"code": code, "message": msg}
	if data != nil {
		e["data"] = data
	}
	if id == nil {
		id = json.RawMessage("null")
	}
	body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "error": e})
	return reply{status: status, header: http.Header{"Content-Type": {"application/json"}}, body: body}
}

func textReply(status int, msg string) reply {
	return reply{status: status, header: http.Header{"Content-Type": {"text/plain; charset=utf-8"}}, body: []byte(msg + "\n")}
}

func clientIP(addr string) string {
	if host, _, err := net.SplitHostPort(addr); err == nil {
		return host
	}
	return addr
}

func set(list []string) map[string]bool {
	m := make(map[string]bool, len(list))
	for _, s := range list {
		m[s] = true
	}
	return m
}
