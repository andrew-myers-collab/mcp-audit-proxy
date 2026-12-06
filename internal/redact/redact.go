// Package redact removes secrets from JSON values before they go to the call log.
package redact

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Mask replaces the value of a secret key (rule R0).
const Mask = "[REDACTED]"

// builtin holds the pattern rules R1 to R5. An empty repl gives "[REDACTED:<id>]".
var builtin = []struct{ id, expr, repl string }{
	{"R1", `(?i)bearer\s+[A-Za-z0-9\-._~+/]+=*`, ""},
	{"R2", `eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}`, ""},
	{"R3", `\b(AKIA|ASIA)[0-9A-Z]{16}\b`, ""},
	{"R4", `-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----`, ""},
	{"R5", `(?i)\b(password|passwd|pwd|secret|token|api[_-]?key)\s*[:=]\s*[^\s&;,"']+`, "${1}=[REDACTED:R5]"},
}

type rule struct {
	re      *regexp.Regexp
	repl    string
	literal bool
}

// Redactor applies the key rule R0 and the pattern rules R1, R2, ... to JSON values.
type Redactor struct {
	keys  []string
	rules []rule
}

// New makes a Redactor. Extra patterns become rules R6, R7, ... in order.
func New(keys, extra []string) (*Redactor, error) {
	r := &Redactor{}
	for _, k := range keys {
		if k != "" {
			r.keys = append(r.keys, strings.ToLower(k))
		}
	}
	for _, b := range builtin {
		if b.repl == "" {
			r.rules = append(r.rules, rule{regexp.MustCompile(b.expr), "[REDACTED:" + b.id + "]", true})
		} else {
			r.rules = append(r.rules, rule{regexp.MustCompile(b.expr), b.repl, false})
		}
	}
	for i, p := range extra {
		re, err := regexp.Compile(p)
		if err != nil {
			return nil, err
		}
		r.rules = append(r.rules, rule{re, "[REDACTED:R" + strconv.Itoa(6+i) + "]", true})
	}
	return r, nil
}

// String applies the pattern rules to one string.
func (r *Redactor) String(s string) string {
	for _, ru := range r.rules {
		if ru.literal {
			s = ru.re.ReplaceAllLiteralString(s, ru.repl)
		} else {
			s = ru.re.ReplaceAllString(s, ru.repl)
		}
	}
	return s
}

// secretKey applies rule R0: the lowercase key contains a redact key.
func (r *Redactor) secretKey(k string) bool {
	lk := strings.ToLower(k)
	for _, s := range r.keys {
		if strings.Contains(lk, s) {
			return true
		}
	}
	return false
}

// Value returns a redacted deep copy of v, a value decoded by encoding/json.
func (r *Redactor) Value(v any) any {
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, e := range t {
			if r.secretKey(k) {
				out[k] = Mask
			} else {
				out[k] = r.Value(e)
			}
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, e := range t {
			out[i] = r.Value(e)
		}
		return out
	case string:
		return r.String(t)
	default:
		return v
	}
}

// JSON decodes raw with UseNumber, redacts it, and returns compact JSON with sorted keys.
func (r *Redactor) JSON(raw []byte) (json.RawMessage, error) {
	v, err := Decode(raw)
	if err != nil {
		return nil, err
	}
	return json.Marshal(r.Value(v))
}

// Decode decodes exactly one JSON value and keeps numbers as json.Number.
func Decode(raw []byte) (any, error) {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var v any
	if err := d.Decode(&v); err != nil {
		return nil, err
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, errors.New("trailing data after JSON value")
	}
	return v, nil
}

// Truncate returns at most n bytes of b, cut at a UTF-8 boundary.
func Truncate(b []byte, n int) string {
	if len(b) <= n {
		return string(b)
	}
	for n > 0 && !utf8.RuneStart(b[n]) {
		n--
	}
	return string(b[:n])
}
