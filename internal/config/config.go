// Package config loads and checks the proxy config file.
package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Config holds the proxy settings. The JSON keys are the config file keys.
type Config struct {
	Listen               string   `json:"listen"`
	Path                 string   `json:"path"`
	Upstream             string   `json:"upstream"`
	Log                  string   `json:"log"`
	AllowNonLoopback     bool     `json:"allow_non_loopback"`
	AllowMethods         []string `json:"allow_methods"`
	AllowTools           []string `json:"allow_tools"`
	AllowedOrigins       []string `json:"allowed_origins"`
	MaxBodyBytes         int64    `json:"max_body_bytes"`
	MaxArgBytes          int      `json:"max_arg_bytes"`
	MaxStringBytes       int      `json:"max_string_bytes"`
	MaxDepth             int      `json:"max_depth"`
	RedactKeys           []string `json:"redact_keys"`
	ExtraPatterns        []string `json:"extra_patterns"`
	UpstreamTimeoutMS    int      `json:"upstream_timeout_ms"`
	LogResults           bool     `json:"log_results"`
	MaxLoggedResultBytes int      `json:"max_logged_result_bytes"`
	Sync                 bool     `json:"sync"`
}

// Default returns the values of the sample config. Parse starts from these values.
func Default() Config {
	return Config{
		Listen:               "127.0.0.1:8787",
		Path:                 "/mcp",
		Upstream:             "http://127.0.0.1:9000/mcp",
		Log:                  "audit.jsonl",
		AllowMethods:         []string{"initialize", "notifications/initialized", "server/discover", "ping", "tools/list", "tools/call"},
		AllowTools:           []string{"get_item", "list_orders", "echo"},
		AllowedOrigins:       []string{"http://localhost"},
		MaxBodyBytes:         65536,
		MaxArgBytes:          8192,
		MaxStringBytes:       4096,
		MaxDepth:             32,
		RedactKeys:           []string{"password", "passwd", "secret", "token", "api_key", "apikey", "authorization", "private_key", "credential"},
		ExtraPatterns:        []string{},
		UpstreamTimeoutMS:    10000,
		LogResults:           true,
		MaxLoggedResultBytes: 4096,
		Sync:                 true,
	}
}

// Error is one config problem with its CFG code.
type Error struct {
	Code string
	Msg  string
}

func (e Error) String() string { return e.Code + " " + e.Msg }

// Errors is the list of problems in one config file.
type Errors []Error

func (es Errors) Error() string {
	lines := make([]string, len(es))
	for i, e := range es {
		lines[i] = e.String()
	}
	return strings.Join(lines, "\n")
}

// Load reads and checks a config file. A check failure gives an Errors value.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	c, errs := Parse(data)
	if errs != nil {
		return nil, errs
	}
	return c, nil
}

// Parse decodes and checks config JSON. It returns nil errors when the config is valid.
func Parse(data []byte) (*Config, Errors) {
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil || raw == nil {
		return nil, Errors{{"CFG001", "config is not a JSON object"}}
	}
	var errs Errors
	known := knownKeys()
	keys := make([]string, 0, len(raw))
	for k := range raw {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if !known[k] {
			errs = append(errs, Error{"CFG002", fmt.Sprintf("unknown key %q", k)})
		}
	}
	c := Default()
	if err := json.Unmarshal(data, &c); err != nil {
		return nil, append(errs, Error{"CFG001", "bad value: " + err.Error()})
	}
	errs = append(errs, c.check()...)
	if len(errs) > 0 {
		return nil, errs
	}
	return &c, nil
}

// knownKeys reads the JSON keys from the Config struct tags.
func knownKeys() map[string]bool {
	known := map[string]bool{}
	t := reflect.TypeOf(Config{})
	for i := 0; i < t.NumField(); i++ {
		known[strings.Split(t.Field(i).Tag.Get("json"), ",")[0]] = true
	}
	return known
}

func (c *Config) check() Errors {
	var errs Errors
	add := func(code, format string, a ...any) {
		errs = append(errs, Error{code, fmt.Sprintf(format, a...)})
	}
	if !validListen(c.Listen) {
		add("CFG003", "bad listen address %q", c.Listen)
	}
	if u, err := url.Parse(c.Upstream); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		add("CFG003", "bad upstream URL %q", c.Upstream)
	}
	if !strings.HasPrefix(c.Path, "/") {
		add("CFG003", "path must start with /: %q", c.Path)
	}
	limits := []struct {
		name  string
		value int64
	}{
		{"max_body_bytes", c.MaxBodyBytes},
		{"max_arg_bytes", int64(c.MaxArgBytes)},
		{"max_string_bytes", int64(c.MaxStringBytes)},
		{"max_depth", int64(c.MaxDepth)},
		{"upstream_timeout_ms", int64(c.UpstreamTimeoutMS)},
		{"max_logged_result_bytes", int64(c.MaxLoggedResultBytes)},
	}
	for _, l := range limits {
		if l.value <= 0 {
			add("CFG004", "%s must be greater than 0", l.name)
		}
	}
	for i, p := range c.ExtraPatterns {
		if _, err := regexp.Compile(p); err != nil {
			add("CFG005", "extra_patterns[%d] does not compile: %v", i, err)
		}
	}
	if len(c.AllowTools) == 0 && contains(c.AllowMethods, "tools/call") {
		add("CFG006", "allow_tools is empty but tools/call is allowed")
	}
	return errs
}

func validListen(s string) bool {
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		return false
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 0 || n > 65535 {
		return false
	}
	return host == "" || host == "localhost" || net.ParseIP(host) != nil
}

// IsLoopback reports whether a listen address binds only to the loopback interface.
func IsLoopback(listen string) bool {
	host, _, err := net.SplitHostPort(listen)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
