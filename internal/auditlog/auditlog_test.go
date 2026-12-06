package auditlog

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

var fixed = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

func sample(tool string) Record {
	return Record{
		Time:       FormatTime(fixed),
		Client:     "127.0.0.1",
		Method:     "tools/call",
		ID:         json.RawMessage(`1`),
		Tool:       tool,
		Decision:   "forwarded",
		Args:       json.RawMessage(`{"item":"DEMO-1001"}`),
		HTTPStatus: 200,
	}
}

func openLog(t *testing.T, path string) *Logger {
	t.Helper()
	l, err := Open(path, true)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// writeLog writes n records to a new log and returns its lines.
func writeLog(t *testing.T, n int) (string, []string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l := openLog(t, path)
	for i := 0; i < n; i++ {
		if _, err := l.Append(sample("echo")); err != nil {
			t.Fatal(err)
		}
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return path, strings.Split(strings.TrimRight(string(data), "\n"), "\n")
}

func wantBroken(t *testing.T, lines []string, line int, reason string) {
	t.Helper()
	_, err := Verify(strings.NewReader(strings.Join(lines, "\n") + "\n"))
	var b *BrokenError
	if !errors.As(err, &b) || b.Line != line || b.Reason != reason {
		t.Fatalf("want BROKEN at line %d: %s, got %v", line, reason, err)
	}
}

func TestFirstPrevHashIsZeros(t *testing.T) {
	l := openLog(t, filepath.Join(t.TempDir(), "audit.jsonl"))
	defer l.Close()
	r, err := l.Append(sample("echo"))
	if err != nil {
		t.Fatal(err)
	}
	if r.Seq != 1 || r.PrevHash != strings.Repeat("0", 64) || len(r.Hash) != 64 {
		t.Errorf("got seq %d prev %q hash %q", r.Seq, r.PrevHash, r.Hash)
	}
}

func TestChainOfThreeVerifies(t *testing.T) {
	path, lines := writeLog(t, 3)
	res, err := VerifyFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var last Record
	if err := json.Unmarshal([]byte(lines[2]), &last); err != nil {
		t.Fatal(err)
	}
	if res.Records != 3 || res.LastSeq != 3 || res.Head != last.Hash {
		t.Errorf("got %+v, want head %s", res, last.Hash)
	}
}

func TestEditedValueGivesHashMismatch(t *testing.T) {
	_, lines := writeLog(t, 3)
	lines[1] = strings.Replace(lines[1], `"tool":"echo"`, `"tool":"get_item"`, 1)
	wantBroken(t, lines, 2, "hash mismatch")
}

func TestDeletedLineGivesSeqGap(t *testing.T) {
	_, lines := writeLog(t, 3)
	wantBroken(t, []string{lines[0], lines[2]}, 2, "seq gap")
}

func TestReorderedLines(t *testing.T) {
	_, lines := writeLog(t, 3)
	wantBroken(t, []string{lines[0], lines[2], lines[1]}, 2, "seq gap")
}

func TestPrevHashMismatchAndBadJSON(t *testing.T) {
	_, lines := writeLog(t, 2)
	var r Record
	if err := json.Unmarshal([]byte(lines[1]), &r); err != nil {
		t.Fatal(err)
	}
	edited := strings.Replace(lines[1], r.PrevHash, strings.Repeat("f", 64), 1)
	wantBroken(t, []string{lines[0], edited}, 2, "prev_hash mismatch")
	wantBroken(t, []string{lines[0], "not json"}, 2, "bad json")
}

func TestRecordRoundTripIsByteStable(t *testing.T) {
	args, err := Canonical([]byte(`{"z": 1.50, "a": "<tag> & é", "n": [1, 2e3]}`))
	if err != nil {
		t.Fatal(err)
	}
	if string(args) != `{"a":"\u003ctag\u003e \u0026 é","n":[1,2e3],"z":1.50}` {
		t.Errorf("canonical form: %s", args)
	}
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l := openLog(t, path)
	r := sample("echo")
	r.ID, r.Args, r.Result = json.RawMessage(`"abc"`), args, json.RawMessage(`[1,2]`)
	if _, err := l.Append(r); err != nil {
		t.Fatal(err)
	}
	l.Close()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	line := strings.TrimRight(string(data), "\n")
	var back Record
	if err := json.Unmarshal([]byte(line), &back); err != nil {
		t.Fatal(err)
	}
	again, err := json.Marshal(back)
	if err != nil {
		t.Fatal(err)
	}
	if string(again) != line {
		t.Errorf("round trip changed bytes:\n%s\n%s", line, again)
	}
}

func TestRestartContinuesSeq(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l := openLog(t, path)
	l.Append(sample("echo"))
	l.Append(sample("echo"))
	l.Close()
	l = openLog(t, path)
	r, err := l.Append(sample("get_item"))
	l.Close()
	if err != nil || r.Seq != 3 {
		t.Fatalf("got seq %d, %v", r.Seq, err)
	}
	res, err := VerifyFile(path)
	if err != nil || res.Records != 3 {
		t.Errorf("got %+v, %v", res, err)
	}
}

func TestOpenRefusesBrokenLog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	if err := os.WriteFile(path, []byte("garbage\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Open(path, false)
	var b *BrokenError
	if !errors.As(err, &b) || b.Line != 1 {
		t.Errorf("want BrokenError at line 1, got %v", err)
	}
}

func TestConcurrentAppends(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l := openLog(t, path)
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := l.Append(sample("echo")); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	l.Close()
	res, err := VerifyFile(path)
	if err != nil || res.Records != 20 {
		t.Errorf("got %+v, %v", res, err)
	}
}

func TestFormatTime(t *testing.T) {
	in := time.Date(2026, 1, 2, 3, 4, 5, 6_000_000, time.FixedZone("plus1", 3600))
	if got := FormatTime(in); got != "2026-01-02T02:04:05.006Z" {
		t.Errorf("got %s", got)
	}
}
