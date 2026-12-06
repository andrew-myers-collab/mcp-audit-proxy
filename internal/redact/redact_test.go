package redact

import (
	"encoding/json"
	"testing"
)

// Fake secrets are joined from parts at run time, so no file on disk holds one.

var testKeys = []string{"password", "secret", "token", "api_key", "authorization", "credential"}

func newRedactor(t *testing.T, extra ...string) *Redactor {
	t.Helper()
	r, err := New(testKeys, extra)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func redactJSON(t *testing.T, r *Redactor, in string) string {
	t.Helper()
	out, err := r.JSON([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

// R0 masks a secret key at any depth.
func TestR0NestedKey(t *testing.T) {
	r := newRedactor(t)
	got := redactJSON(t, r, `{"user":"demo","auth":{"inner":{"Password":"abc"}},"list":[{"API_KEY":"k1"}]}`)
	want := `{"auth":{"inner":{"Password":"[REDACTED]"}},"list":[{"API_KEY":"[REDACTED]"}],"user":"demo"}`
	if got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}

// R0 masks numbers, objects, and arrays too.
func TestR0NonStringValue(t *testing.T) {
	r := newRedactor(t)
	got := redactJSON(t, r, `{"client_secret":12345,"credentials":{"a":1},"token_list":[1,2],"ok":true}`)
	want := `{"client_secret":"[REDACTED]","credentials":"[REDACTED]","ok":true,"token_list":"[REDACTED]"}`
	if got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}

func TestPatternRules(t *testing.T) {
	cases := []struct{ name, in, want string }{
		{"R1", "Authorization: " + "Bear" + "er abc.DEF-123_~+/==", "Authorization: [REDACTED:R1]"},
		{"R2", "jwt " + "eyJ" + "hbGciOi" + "." + "eyJzdWIi" + "." + "c2lnbmF0dXJl" + " end", "jwt [REDACTED:R2] end"},
		{"R3", "id " + "AKIA" + "FAKEFAKEFAKEFAKE" + " end", "id [REDACTED:R3] end"},
		{"R4", "k=-----BEGIN " + "RSA PRIVATE KEY-----\nMIIfake\nfake\n-----END " + "RSA PRIVATE KEY----- end", "k=[REDACTED:R4] end"},
		{"R5", "url?pass" + "word=hunter2&next=1", "url?password=[REDACTED:R5]&next=1"},
		{"R5 key with colon", "API-Key: abc123", "API-Key=[REDACTED:R5]"},
	}
	r := newRedactor(t)
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := r.String(c.in); got != c.want {
				t.Errorf("got %q, want %q", got, c.want)
			}
		})
	}
}

func TestExtraPatterns(t *testing.T) {
	r := newRedactor(t, `DEMO-SECRET-\d+`, `ZZ\d{3}`)
	if got := r.String("a DEMO-SECRET-42 b ZZ123"); got != "a [REDACTED:R6] b [REDACTED:R7]" {
		t.Errorf("got %q", got)
	}
}

func TestBadExtraPattern(t *testing.T) {
	if _, err := New(testKeys, []string{"("}); err == nil {
		t.Error("want error for a bad pattern")
	}
}

func TestR5NoHitOnTokenizer(t *testing.T) {
	r := newRedactor(t)
	if got := r.String("tokenizer: on"); got != "tokenizer: on" {
		t.Errorf("got %q", got)
	}
}

func TestTruncateAtUTF8Boundary(t *testing.T) {
	b := []byte("ab€cd") // the euro sign is 3 bytes, at index 2 to 4
	cases := []struct {
		n    int
		want string
	}{
		{2, "ab"}, {3, "ab"}, {4, "ab"}, {5, "ab€"}, {100, "ab€cd"},
	}
	for _, c := range cases {
		if got := Truncate(b, c.n); got != c.want {
			t.Errorf("Truncate(%d) = %q, want %q", c.n, got, c.want)
		}
	}
}

func TestValueIsDeepCopy(t *testing.T) {
	r := newRedactor(t)
	in := map[string]any{"password": "x", "nested": map[string]any{"secret": "y"}}
	_ = r.Value(in)
	if in["password"] != "x" || in["nested"].(map[string]any)["secret"] != "y" {
		t.Errorf("input changed: %v", in)
	}
}

func TestJSONKeepsNumbersAndSortsKeys(t *testing.T) {
	r := newRedactor(t)
	if got := redactJSON(t, r, `{"b": 1.50, "a": [true, null]}`); got != `{"a":[true,null],"b":1.50}` {
		t.Errorf("got %s", got)
	}
	if _, err := r.JSON([]byte(`{"a":1} {"b":2}`)); err == nil {
		t.Error("want error for trailing data")
	}
	var v any
	_ = json.Unmarshal([]byte(`"Bear`+`er abcdef"`), &v)
	if r.Value(v) != "[REDACTED:R1]" {
		t.Errorf("string value not redacted: %v", r.Value(v))
	}
}
