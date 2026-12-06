package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mcp-audit-proxy/internal/auditlog"
	"mcp-audit-proxy/internal/config"
)

func runCmd(args ...string) (int, string, string) {
	var out, errOut bytes.Buffer
	code := run(args, &out, &errOut)
	return code, out.String(), errOut.String()
}

// writeConfig writes the default config with changes and returns its path.
func writeConfig(t *testing.T, dir string, mod func(*config.Config)) string {
	t.Helper()
	cfg := config.Default()
	cfg.Log = filepath.Join(dir, "audit.jsonl")
	if mod != nil {
		mod(&cfg)
	}
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestVersion(t *testing.T) {
	if code, out, _ := runCmd("version"); code != 0 || out != "mcp-audit-proxy 0.1.0\n" {
		t.Errorf("got %d %q", code, out)
	}
}

func TestUnknownCommand(t *testing.T) {
	if code, _, _ := runCmd("nope"); code != 2 {
		t.Errorf("got %d", code)
	}
}

func TestCheckConfig(t *testing.T) {
	dir := t.TempDir()
	good := writeConfig(t, dir, nil)
	if code, out, _ := runCmd("check-config", "--config", good); code != 0 || out != "OK\n" {
		t.Errorf("good config: %d %q", code, out)
	}
	bad := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(bad, []byte(`{"max_depth":0,"bogus":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, _ := runCmd("check-config", "--config", bad)
	if code != 2 || out != "CFG002 unknown key \"bogus\"\nCFG004 max_depth must be greater than 0\n" {
		t.Errorf("bad config: %d %q", code, out)
	}
}

func TestServeRefusesNonLoopback(t *testing.T) {
	path := writeConfig(t, t.TempDir(), func(c *config.Config) { c.Listen = "0.0.0.0:8787" })
	code, _, errOut := runCmd("serve", "--config", path)
	if code != 2 || !strings.Contains(errOut, "loopback") {
		t.Errorf("got %d %q", code, errOut)
	}
}

func TestServeRefusesBrokenLog(t *testing.T) {
	dir := t.TempDir()
	path := writeConfig(t, dir, nil)
	if err := os.WriteFile(filepath.Join(dir, "audit.jsonl"), []byte("garbage\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, errOut := runCmd("serve", "--config", path)
	if code != 2 || !strings.Contains(errOut, "BROKEN at line 1: bad json") {
		t.Errorf("got %d %q", code, errOut)
	}
}

func TestServeRefusesBadConfig(t *testing.T) {
	path := writeConfig(t, t.TempDir(), func(c *config.Config) { c.Upstream = "not a url" })
	if code, _, errOut := runCmd("serve", "--config", path); code != 2 || !strings.Contains(errOut, "CFG003") {
		t.Errorf("got %d %q", code, errOut)
	}
}

func TestMoveAside(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "audit.jsonl")
	for n := 1; n <= 2; n++ {
		if err := os.WriteFile(log, []byte("x\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := moveAside(log)
		want := log + ".broken-" + string(rune('0'+n))
		if err != nil || got != want {
			t.Fatalf("got %q %v, want %q", got, err, want)
		}
	}
}

func TestVerifyCommand(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")
	lg, err := auditlog.Open(path, false)
	if err != nil {
		t.Fatal(err)
	}
	var last auditlog.Record
	for i := 0; i < 2; i++ {
		if last, err = lg.Append(auditlog.Record{Method: "ping", Decision: "forwarded"}); err != nil {
			t.Fatal(err)
		}
	}
	lg.Close()
	if code, out, _ := runCmd("verify", "--log", path); code != 0 || out != "OK 2 records, head "+last.Hash+"\n" {
		t.Errorf("good log: %d %q", code, out)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	tampered := strings.Replace(string(data), `"method":"ping"`, `"method":"pong"`, 1)
	if err := os.WriteFile(path, []byte(tampered), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out, _ := runCmd("verify", "--log", path); code != 1 || out != "BROKEN at line 1: hash mismatch\n" {
		t.Errorf("tampered log: %d %q", code, out)
	}
	if code, _, _ := runCmd("verify", "--log", filepath.Join(dir, "missing.jsonl")); code != 2 {
		t.Errorf("missing log: %d", code)
	}
}
