package config

import (
	"strings"
	"testing"

	"mcp-audit-proxy/samples"
)

func TestSampleConfigValid(t *testing.T) {
	c, errs := Parse(samples.Config)
	if errs != nil {
		t.Fatalf("sample config: %v", errs)
	}
	if c.Listen != "127.0.0.1:8787" || c.Path != "/mcp" || c.MaxDepth != 32 || !c.LogResults || !c.Sync {
		t.Errorf("unexpected values: %+v", c)
	}
	if len(c.AllowTools) != 3 || len(c.RedactKeys) != 9 {
		t.Errorf("lists not read: %+v", c)
	}
}

func TestConfigErrors(t *testing.T) {
	cases := []struct{ name, json, code string }{
		{"CFG001 not JSON", `{"listen":`, "CFG001"},
		{"CFG001 not an object", `[1,2]`, "CFG001"},
		{"CFG001 wrong type", `{"max_depth":"deep"}`, "CFG001"},
		{"CFG002 unknown key", `{"bogus":1}`, "CFG002"},
		{"CFG003 bad upstream", `{"upstream":"ftp://127.0.0.1/mcp"}`, "CFG003"},
		{"CFG003 bad listen", `{"listen":"no-port"}`, "CFG003"},
		{"CFG004 zero limit", `{"max_depth":0}`, "CFG004"},
		{"CFG004 negative limit", `{"max_body_bytes":-1}`, "CFG004"},
		{"CFG005 bad pattern", `{"extra_patterns":["("]}`, "CFG005"},
		{"CFG006 empty tools", `{"allow_tools":[]}`, "CFG006"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cfg, errs := Parse([]byte(c.json))
			if cfg != nil || len(errs) == 0 {
				t.Fatalf("want %s, got valid config", c.code)
			}
			if errs[0].Code != c.code || !strings.HasPrefix(errs[0].String(), c.code+" ") {
				t.Errorf("want %s, got %v", c.code, errs)
			}
		})
	}
}

func TestEmptyToolsWithoutToolsCallIsValid(t *testing.T) {
	if _, errs := Parse([]byte(`{"allow_tools":[],"allow_methods":["ping"]}`)); errs != nil {
		t.Errorf("want valid, got %v", errs)
	}
}

func TestNonLoopbackRefused(t *testing.T) {
	cases := []struct {
		listen string
		want   bool
	}{
		{"127.0.0.1:8787", true},
		{"localhost:8787", true},
		{"[::1]:8787", true},
		{"0.0.0.0:8787", false},
		{":8787", false},
		{"10.0.0.5:8787", false},
	}
	for _, c := range cases {
		if got := IsLoopback(c.listen); got != c.want {
			t.Errorf("IsLoopback(%q) = %v, want %v", c.listen, got, c.want)
		}
	}
}
