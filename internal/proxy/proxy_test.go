package proxy

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"mcp-audit-proxy/internal/auditlog"
	"mcp-audit-proxy/internal/config"
	"mcp-audit-proxy/internal/fakeupstream"
)

var fixed = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

const getItem = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_item","arguments":{"item":"DEMO-1001"}}}`

type env struct {
	url     string
	logPath string
}

// newEnv starts upstream and the proxy in front of it, with a fixed clock and a log in a temp folder.
func newEnv(t *testing.T, upstream http.Handler, mod func(*config.Config)) env {
	t.Helper()
	dir := t.TempDir()
	up := httptest.NewServer(upstream)
	t.Cleanup(up.Close)
	cfg := config.Default()
	cfg.Upstream = up.URL + "/mcp"
	cfg.Log = filepath.Join(dir, "audit.jsonl")
	cfg.Sync = false
	if mod != nil {
		mod(&cfg)
	}
	lg, err := auditlog.Open(cfg.Log, cfg.Sync)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { lg.Close() })
	h, err := New(&cfg, lg)
	if err != nil {
		t.Fatal(err)
	}
	h.Now = func() time.Time { return fixed }
	px := httptest.NewServer(h)
	t.Cleanup(px.Close)
	return env{url: px.URL + cfg.Path, logPath: cfg.Log}
}

func post(t *testing.T, url, body string, hdr map[string]string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp, string(b)
}

// records reads the log, checks that it verifies, and returns its records.
func records(t *testing.T, path string) []auditlog.Record {
	t.Helper()
	if _, err := auditlog.VerifyFile(path); err != nil {
		t.Fatalf("log does not verify: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var recs []auditlog.Record
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if line == "" {
			continue
		}
		var r auditlog.Record
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatal(err)
		}
		recs = append(recs, r)
	}
	return recs
}

// only returns the one record in the log.
func only(t *testing.T, path string) auditlog.Record {
	t.Helper()
	recs := records(t, path)
	if len(recs) != 1 {
		t.Fatalf("want 1 record, got %d", len(recs))
	}
	return recs[0]
}

type rpcReply struct {
	ID     json.RawMessage `json:"id"`
	Result json.RawMessage `json:"result"`
	Error  *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func decode(t *testing.T, body string) rpcReply {
	t.Helper()
	var r rpcReply
	if err := json.Unmarshal([]byte(body), &r); err != nil {
		t.Fatalf("reply is not JSON: %q", body)
	}
	return r
}

// wantBlocked checks status, JSON-RPC code (0 for none), and the log rule.
func wantBlocked(t *testing.T, e env, resp *http.Response, body string, status, code int, rule string) auditlog.Record {
	t.Helper()
	if resp.StatusCode != status {
		t.Errorf("status %d, want %d (body %q)", resp.StatusCode, status, body)
	}
	if code != 0 {
		r := decode(t, body)
		if r.Error == nil || r.Error.Code != code {
			t.Errorf("want JSON-RPC error %d, got %q", code, body)
		}
	}
	rec := only(t, e.logPath)
	if rec.Rule != rule || rec.HTTPStatus != status {
		t.Errorf("log rule %q status %d, want %q %d", rec.Rule, rec.HTTPStatus, rule, status)
	}
	return rec
}

func counted(h http.Handler, n *atomic.Int32) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.Add(1)
		h.ServeHTTP(w, r)
	})
}

func TestPRX001NotPost(t *testing.T) {
	e := newEnv(t, fakeupstream.New(false), nil)
	resp, err := http.Get(e.url)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.Header.Get("Allow") != "POST" {
		t.Errorf("Allow = %q", resp.Header.Get("Allow"))
	}
	rec := wantBlocked(t, e, resp, "", http.StatusMethodNotAllowed, 0, "PRX001")
	if rec.Decision != "blocked" {
		t.Errorf("decision %q", rec.Decision)
	}
}

func TestOtherPathNotFoundAndNotLogged(t *testing.T) {
	e := newEnv(t, fakeupstream.New(false), nil)
	resp, _ := post(t, strings.TrimSuffix(e.url, "/mcp")+"/other", getItem, nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("status %d", resp.StatusCode)
	}
	if recs := records(t, e.logPath); len(recs) != 0 {
		t.Errorf("want no records, got %d", len(recs))
	}
}

func TestPRX002Origin(t *testing.T) {
	e := newEnv(t, fakeupstream.New(false), nil)
	resp, body := post(t, e.url, getItem, map[string]string{"Origin": "http://evil.example"})
	wantBlocked(t, e, resp, body, http.StatusForbidden, 0, "PRX002")
	resp, _ = post(t, e.url, getItem, map[string]string{"Origin": "http://localhost"})
	if resp.StatusCode != http.StatusOK {
		t.Errorf("allowed origin: status %d", resp.StatusCode)
	}
}

func TestPRX003BodyTooLarge(t *testing.T) {
	e := newEnv(t, fakeupstream.New(false), func(c *config.Config) { c.MaxBodyBytes = 64 })
	resp, body := post(t, e.url, getItem, nil)
	wantBlocked(t, e, resp, body, http.StatusRequestEntityTooLarge, 0, "PRX003")
}

func TestPRX004BadRequest(t *testing.T) {
	cases := []struct {
		name, body string
		code       int
	}{
		{"bad json", `{"jsonrpc":`, -32700},
		{"missing jsonrpc", `{"id":1,"method":"ping"}`, -32600},
		{"not an object", `"ping"`, -32600},
		{"null id", `{"jsonrpc":"2.0","id":null,"method":"ping"}`, -32600},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t, fakeupstream.New(false), nil)
			resp, body := post(t, e.url, c.body, nil)
			wantBlocked(t, e, resp, body, http.StatusBadRequest, c.code, "PRX004")
		})
	}
}

func TestBatchArrayRefused(t *testing.T) {
	var calls atomic.Int32
	e := newEnv(t, counted(fakeupstream.New(false), &calls), nil)
	resp, body := post(t, e.url, `[{"jsonrpc":"2.0","id":1,"method":"ping"}]`, nil)
	wantBlocked(t, e, resp, body, http.StatusBadRequest, -32600, "PRX004")
	if calls.Load() != 0 {
		t.Error("batch reached upstream")
	}
}

func TestPRX005MethodNotAllowed(t *testing.T) {
	var calls atomic.Int32
	e := newEnv(t, counted(fakeupstream.New(false), &calls), nil)
	resp, body := post(t, e.url, `{"jsonrpc":"2.0","id":"r1","method":"resources/list"}`, nil)
	rec := wantBlocked(t, e, resp, body, http.StatusOK, -32601, "PRX005")
	r := decode(t, body)
	if r.Error.Message != "method not allowed by proxy" || string(r.ID) != `"r1"` {
		t.Errorf("reply %q", body)
	}
	if rec.Method != "resources/list" || string(rec.ID) != `"r1"` || calls.Load() != 0 {
		t.Errorf("record %+v, upstream calls %d", rec, calls.Load())
	}
}

func TestPRX006ToolNotAllowed(t *testing.T) {
	var calls atomic.Int32
	e := newEnv(t, counted(fakeupstream.New(false), &calls), nil)
	resp, body := post(t, e.url, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"delete_order","arguments":{"order":"DEMO-ORD-1"}}}`, nil)
	rec := wantBlocked(t, e, resp, body, http.StatusOK, -32001, "PRX006")
	if decode(t, body).Error.Message != "tool not allowed by proxy" {
		t.Errorf("reply %q", body)
	}
	if rec.Tool != "delete_order" || rec.Decision != "blocked" || string(rec.Args) != `{"order":"DEMO-ORD-1"}` || calls.Load() != 0 {
		t.Errorf("record %+v, upstream calls %d", rec, calls.Load())
	}
}

func TestPRX007ArgumentLimits(t *testing.T) {
	cases := []struct{ limit, args string }{
		{"max_arg_bytes", `{"text":"` + strings.Repeat("a", 9000) + `"}`},
		{"max_string_bytes", `{"text":"` + strings.Repeat("a", 101) + `"}`},
		{"max_depth", `{"a":{"a":{"a":{"a":{"a":{"a":1}}}}}}`},
	}
	for _, c := range cases {
		t.Run(c.limit, func(t *testing.T) {
			var calls atomic.Int32
			e := newEnv(t, counted(fakeupstream.New(false), &calls), func(cfg *config.Config) {
				cfg.MaxStringBytes = 100
				cfg.MaxDepth = 5
			})
			resp, body := post(t, e.url, `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"echo","arguments":`+c.args+`}}`, nil)
			wantBlocked(t, e, resp, body, http.StatusOK, -32002, "PRX007")
			if !strings.Contains(decode(t, body).Error.Message, c.limit) || calls.Load() != 0 {
				t.Errorf("reply %q, upstream calls %d", body, calls.Load())
			}
		})
	}
}

func TestLimitsAllowNormalArguments(t *testing.T) {
	e := newEnv(t, fakeupstream.New(false), func(cfg *config.Config) { cfg.MaxDepth = 5 })
	resp, _ := post(t, e.url, `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"echo","arguments":{"a":{"a":{"a":{"a":{"a":1}}}}}}}`, nil)
	if resp.StatusCode != http.StatusOK || only(t, e.logPath).Decision != "forwarded" {
		t.Errorf("depth 5 must pass, status %d", resp.StatusCode)
	}
}

func TestPRX008UpstreamFailure(t *testing.T) {
	dead := httptest.NewServer(http.NotFoundHandler())
	deadURL := dead.URL + "/mcp"
	dead.Close()
	cases := []struct {
		name     string
		upstream http.Handler
		mod      func(*config.Config)
	}{
		{"unreachable", fakeupstream.New(false), func(c *config.Config) { c.Upstream = deadURL }},
		{"non-2xx", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "upstream-private-detail", http.StatusInternalServerError)
		}), nil},
		{"timeout", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-r.Context().Done():
			case <-time.After(10 * time.Second):
			}
		}), func(c *config.Config) { c.UpstreamTimeoutMS = 50 }},
		{"stream ends without response", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			io.WriteString(w, "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{}}\n\n")
		}), nil},
		{"not JSON", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			io.WriteString(w, "upstream-private-detail")
		}), nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t, c.upstream, c.mod)
			resp, body := post(t, e.url, getItem, nil)
			rec := wantBlocked(t, e, resp, body, http.StatusBadGateway, -32003, "PRX008")
			if rec.Decision != "error" || strings.Contains(body, "upstream-private-detail") {
				t.Errorf("decision %q, body %q", rec.Decision, body)
			}
		})
	}
}

func TestAllowedCallForwarded(t *testing.T) {
	e := newEnv(t, fakeupstream.New(false), nil)
	resp, body := post(t, e.url, getItem, nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "DEMO-1001") {
		t.Fatalf("status %d body %q", resp.StatusCode, body)
	}
	if resp.Header.Get("Content-Type") != "application/json" {
		t.Errorf("Content-Type %q", resp.Header.Get("Content-Type"))
	}
	rec := only(t, e.logPath)
	if rec.Seq != 1 || rec.Time != "2026-01-02T03:04:05.000Z" || rec.Client != "127.0.0.1" ||
		rec.Method != "tools/call" || string(rec.ID) != "1" || rec.Tool != "get_item" ||
		rec.Decision != "forwarded" || rec.Rule != "" || string(rec.Args) != `{"item":"DEMO-1001"}` ||
		!strings.Contains(string(rec.Result), "DEMO-1001") || rec.IsError || rec.HTTPStatus != 200 || rec.DurationMS != 0 {
		t.Errorf("record %+v", rec)
	}
}

func TestNotificationGets202AndNoBody(t *testing.T) {
	e := newEnv(t, fakeupstream.New(false), nil)
	resp, body := post(t, e.url, `{"jsonrpc":"2.0","method":"notifications/initialized"}`, nil)
	if resp.StatusCode != http.StatusAccepted || body != "" {
		t.Errorf("status %d body %q", resp.StatusCode, body)
	}
	rec := only(t, e.logPath)
	if rec.Decision != "forwarded" || string(rec.ID) != "null" || rec.HTTPStatus != 202 {
		t.Errorf("record %+v", rec)
	}
}

func TestToolsListFiltered(t *testing.T) {
	e := newEnv(t, fakeupstream.New(false), nil)
	_, body := post(t, e.url, `{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`, nil)
	var r struct {
		Result struct {
			Tools []struct {
				Name string `json:"name"`
			} `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(body), &r); err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tool := range r.Result.Tools {
		names = append(names, tool.Name)
	}
	if strings.Join(names, ",") != "get_item,list_orders,echo" {
		t.Errorf("tools %v", names)
	}
	if rec := only(t, e.logPath); strings.Contains(string(rec.Result), "delete_order") {
		t.Errorf("log result not filtered: %s", rec.Result)
	}
}

func TestSSEResponseReturnedAsJSON(t *testing.T) {
	e := newEnv(t, fakeupstream.New(true), nil)
	resp, body := post(t, e.url, getItem, nil)
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "application/json" || !strings.Contains(body, "DEMO-1001") {
		t.Fatalf("status %d type %q body %q", resp.StatusCode, resp.Header.Get("Content-Type"), body)
	}
	if rec := only(t, e.logPath); rec.DroppedStreamMessages != 1 || rec.Decision != "forwarded" {
		t.Errorf("record %+v", rec)
	}
}

func TestLogRedactedButForwardUnchanged(t *testing.T) {
	e := newEnv(t, fakeupstream.New(false), nil)
	pass := "demo-" + "pass-0001"
	_, body := post(t, e.url, `{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"echo","arguments":{"password":"`+pass+`"}}}`, nil)
	if !strings.Contains(body, pass) {
		t.Errorf("forwarded result changed: %q", body)
	}
	data, err := os.ReadFile(e.logPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"args":{"password":"[REDACTED]"}`) {
		t.Errorf("args not redacted: %s", data)
	}
}

func TestResultTruncated(t *testing.T) {
	e := newEnv(t, fakeupstream.New(false), func(c *config.Config) { c.MaxLoggedResultBytes = 20 })
	post(t, e.url, getItem, nil)
	rec := only(t, e.logPath)
	var s string
	if !rec.ResultTruncated || json.Unmarshal(rec.Result, &s) != nil || len(s) > 20 {
		t.Errorf("record %+v", rec)
	}
}

// capture returns an upstream that sends the request headers to got.
func capture(got chan<- http.Header) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got <- r.Header.Clone()
		w.Header().Set("Mcp-Session-Id", "sess-from-upstream-2")
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{}}`)
	})
}

func TestSessionIDBothWays(t *testing.T) {
	got := make(chan http.Header, 1)
	e := newEnv(t, capture(got), nil)
	resp, _ := post(t, e.url, getItem, map[string]string{"Mcp-Session-Id": "sess-from-client-1", "MCP-Protocol-Version": "2025-11-25"})
	h := <-got
	if h.Get("Mcp-Session-Id") != "sess-from-client-1" || h.Get("MCP-Protocol-Version") != "2025-11-25" {
		t.Errorf("upstream headers %v", h)
	}
	if resp.Header.Get("Mcp-Session-Id") != "sess-from-upstream-2" {
		t.Errorf("client got session %q", resp.Header.Get("Mcp-Session-Id"))
	}
	data, err := os.ReadFile(e.logPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "sess-from") {
		t.Error("session id in log")
	}
}

func TestAuthorizationForwardedNotLogged(t *testing.T) {
	got := make(chan http.Header, 1)
	e := newEnv(t, capture(got), nil)
	auth := "Basic " + "ZGVtbzpub3QtcmVhbA" + "=="
	post(t, e.url, getItem, map[string]string{"Authorization": auth})
	if h := <-got; h.Get("Authorization") != auth {
		t.Errorf("upstream got %q", h.Get("Authorization"))
	}
	data, err := os.ReadFile(e.logPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "ZGVtbzpub3QtcmVhbA") {
		t.Error("Authorization value in log")
	}
}

func TestAcceptDefault(t *testing.T) {
	got := make(chan http.Header, 1)
	e := newEnv(t, capture(got), nil)
	post(t, e.url, getItem, nil)
	if h := <-got; h.Get("Accept") != "application/json, text/event-stream" {
		t.Errorf("Accept %q", h.Get("Accept"))
	}
}
