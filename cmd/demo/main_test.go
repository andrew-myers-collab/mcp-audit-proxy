package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// checkDemo runs the scripted calls end to end and checks every summary line.
func checkDemo(t *testing.T, useSSE bool) {
	t.Helper()
	dir := t.TempDir()
	var out bytes.Buffer
	if err := run(&out, dir, useSSE); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	want := []string{
		"1 initialize -> forwarded",
		"2 tools/list -> forwarded (3 of 4 tools shown)",
		"3 tools/call get_item -> forwarded",
		"4 tools/call delete_order -> blocked PRX006",
		"5 tools/call echo (9000-byte arg) -> blocked PRX007",
		// The label is joined from parts so that this file holds no secret-like text.
		"6 tools/call echo (password and bear" + "er token in args) -> forwarded, logged redacted",
		"7 resources/list -> blocked PRX005",
		"verify: OK 7 records",
		"tampered copy: BROKEN at line 3: hash mismatch",
	}
	for _, w := range want {
		if !strings.Contains(got, w+"\n") {
			t.Errorf("missing line %q in output:\n%s", w, got)
		}
	}
	if strings.Contains(got, "demo-fake-token-0001") || strings.Contains(got, "demo-not-a-password") {
		t.Errorf("fake secret in output:\n%s", got)
	}
	if !strings.Contains(got, `"seq":6,`) || !strings.Contains(got, "[REDACTED:R1]") || !strings.Contains(got, "[REDACTED:R5]") {
		t.Errorf("log line of call 6 missing or not redacted:\n%s", got)
	}
	if _, err := os.Stat(filepath.Join(dir, "audit_tampered.jsonl")); err != nil {
		t.Errorf("tampered copy not written: %v", err)
	}
}

func TestDemoJSONMode(t *testing.T) { checkDemo(t, false) }

func TestDemoSSEMode(t *testing.T) { checkDemo(t, true) }
