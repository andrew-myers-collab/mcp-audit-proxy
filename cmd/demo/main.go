// Command demo runs the fake upstream and the proxy in one process and sends the scripted calls.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"mcp-audit-proxy/internal/auditlog"
	"mcp-audit-proxy/internal/config"
	"mcp-audit-proxy/internal/fakeupstream"
	"mcp-audit-proxy/internal/proxy"
	"mcp-audit-proxy/samples"
)

// notes label demo calls by seq.
var notes = map[int64]string{5: "(9000-byte arg)", 6: "(password and bear" + "er token in args)"}

func main() {
	useSSE := flag.Bool("sse", false, "run the fake upstream in SSE mode")
	flag.Parse()
	if err := run(os.Stdout, "samples", *useSSE); err != nil {
		fmt.Fprintln(os.Stderr, "demo:", err)
		os.Exit(1)
	}
}

// fill puts fake secrets and a large value into a sample line at run time,
// so the committed sample file holds no secret-like string.
func fill(line string) string {
	return strings.NewReplacer(
		"{{BIG_9000}}", strings.Repeat("x", 9000),
		"{{FAKE_BEARER}}", "Bear"+"er demo-fake-token-0001",
		"{{FAKE_PASSWORD_TEXT}}", "login with pass"+"word=demo-not-a-password",
	).Replace(line)
}

// serveOn serves h on a free loopback port and returns its base URL and a stop function.
func serveOn(h http.Handler) (string, func(), error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", nil, err
	}
	srv := &http.Server{Handler: h}
	go srv.Serve(ln)
	return "http://" + ln.Addr().String(), func() { srv.Close() }, nil
}

func run(w io.Writer, outDir string, useSSE bool) error {
	upURL, stopUp, err := serveOn(fakeupstream.New(useSSE))
	if err != nil {
		return err
	}
	defer stopUp()

	cfg, errs := config.Parse(samples.Config)
	if errs != nil {
		return errs
	}
	tmp, err := os.MkdirTemp("", "mcp-audit-demo-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	cfg.Upstream = upURL + "/mcp"
	cfg.Log = filepath.Join(tmp, "audit.jsonl")
	lg, err := auditlog.Open(cfg.Log, cfg.Sync)
	if err != nil {
		return err
	}
	defer lg.Close()
	h, err := proxy.New(cfg, lg)
	if err != nil {
		return err
	}
	proxyURL, stopProxy, err := serveOn(h)
	if err != nil {
		return err
	}
	defer stopProxy()

	calls, shown := 0, 0
	for _, line := range strings.Split(string(samples.Calls), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		calls++
		body, err := post(proxyURL+cfg.Path, fill(line))
		if err != nil {
			return err
		}
		var req struct {
			Method string `json:"method"`
		}
		if json.Unmarshal([]byte(line), &req) == nil && req.Method == "tools/list" {
			shown = countTools(body)
		}
	}

	data, err := os.ReadFile(cfg.Log)
	if err != nil {
		return err
	}
	lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	if len(lines) != calls || calls < 6 {
		return fmt.Errorf("log has %d lines for %d calls", len(lines), calls)
	}
	for _, l := range lines {
		var r auditlog.Record
		if err := json.Unmarshal([]byte(l), &r); err != nil {
			return err
		}
		fmt.Fprintln(w, describe(r, l, shown, len(fakeupstream.Tools)))
	}
	fmt.Fprintln(w, lines[5])

	res, err := auditlog.VerifyFile(cfg.Log)
	if err != nil {
		return fmt.Errorf("verify: %w", err)
	}
	fmt.Fprintf(w, "verify: OK %d records\n", res.Records)

	// Change one value in line 3 of a copy; verify must report it.
	lines[2] = strings.Replace(lines[2], `"tool":"get_item"`, `"tool":"list_orders"`, 1)
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return err
	}
	tampered := filepath.Join(outDir, "audit_tampered.jsonl")
	if err := os.WriteFile(tampered, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		return err
	}
	_, err = auditlog.VerifyFile(tampered)
	var broken *auditlog.BrokenError
	if !errors.As(err, &broken) {
		return fmt.Errorf("tampered copy was not detected: %v", err)
	}
	fmt.Fprintf(w, "tampered copy: %s\n", broken.Error())
	return nil
}

func post(url, body string) ([]byte, error) {
	req, err := http.NewRequest(http.MethodPost, url, strings.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return io.ReadAll(resp.Body)
}

func countTools(body []byte) int {
	var m struct {
		Result struct {
			Tools []json.RawMessage `json:"tools"`
		} `json:"result"`
	}
	if json.Unmarshal(body, &m) != nil {
		return 0
	}
	return len(m.Result.Tools)
}

// describe gives the one-line summary of a log record.
func describe(r auditlog.Record, line string, shown, total int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%d %s", r.Seq, r.Method)
	if r.Tool != "" {
		b.WriteString(" " + r.Tool)
	}
	if n := notes[r.Seq]; n != "" {
		b.WriteString(" " + n)
	}
	b.WriteString(" -> " + r.Decision)
	if r.Rule != "" {
		b.WriteString(" " + r.Rule)
	}
	if r.Method == "tools/list" && r.Decision == "forwarded" {
		fmt.Fprintf(&b, " (%d of %d tools shown)", shown, total)
	}
	if r.Decision == "forwarded" && strings.Contains(line, "[REDACTED") {
		b.WriteString(", logged redacted")
	}
	return b.String()
}
