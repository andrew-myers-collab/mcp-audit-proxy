// Package auditlog writes and verifies the hash-chained JSON-lines call log.
package auditlog

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"
)

// ZeroHash is the prev_hash of the first record.
var ZeroHash = strings.Repeat("0", 64)

// Record is one log line. The field order is the line format.
type Record struct {
	Seq                   int64           `json:"seq"`
	Time                  string          `json:"time"`
	Client                string          `json:"client"`
	Method                string          `json:"method"`
	ID                    json.RawMessage `json:"id"`
	Tool                  string          `json:"tool"`
	Decision              string          `json:"decision"`
	Rule                  string          `json:"rule"`
	Args                  json.RawMessage `json:"args"`
	Result                json.RawMessage `json:"result"`
	ResultTruncated       bool            `json:"result_truncated"`
	IsError               bool            `json:"is_error"`
	DroppedStreamMessages int             `json:"dropped_stream_messages"`
	HTTPStatus            int             `json:"http_status"`
	DurationMS            int64           `json:"duration_ms"`
	PrevHash              string          `json:"prev_hash"`
	Hash                  string          `json:"hash,omitempty"`
}

// FormatTime gives RFC 3339 UTC with milliseconds.
func FormatTime(t time.Time) string {
	return t.UTC().Format("2006-01-02T15:04:05.000Z")
}

// Canonical decodes raw with UseNumber and marshals it again: sorted keys, compact.
func Canonical(raw []byte) (json.RawMessage, error) {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var v any
	if err := d.Decode(&v); err != nil {
		return nil, err
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, errors.New("trailing data after JSON value")
	}
	return json.Marshal(v)
}

// hashOf returns hex SHA-256 of prev_hash + "\n" + the record JSON without the hash field.
func hashOf(r Record) (string, error) {
	r.Hash = ""
	body, err := json.Marshal(r)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(r.PrevHash + "\n" + string(body)))
	return hex.EncodeToString(sum[:]), nil
}

// Logger appends records to one log file. It is safe for concurrent use.
type Logger struct {
	mu   sync.Mutex
	f    *os.File
	seq  int64
	prev string
	sync bool
}

// Open verifies an existing log and continues its chain, or starts a new log.
// A broken log gives a *BrokenError.
func Open(path string, syncEach bool) (*Logger, error) {
	res, err := VerifyFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	return &Logger{f: f, seq: res.LastSeq, prev: res.Head, sync: syncEach}, nil
}

// Append sets seq, prev_hash, and hash, writes the record as one line, and returns it.
func (l *Logger) Append(r Record) (Record, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, m := range []*json.RawMessage{&r.ID, &r.Args, &r.Result} {
		if len(*m) == 0 {
			*m = nil
		}
	}
	r.Seq = l.seq + 1
	r.PrevHash = l.prev
	h, err := hashOf(r)
	if err != nil {
		return r, err
	}
	r.Hash = h
	line, err := json.Marshal(r)
	if err != nil {
		return r, err
	}
	if _, err := l.f.Write(append(line, '\n')); err != nil {
		return r, err
	}
	if l.sync {
		if err := l.f.Sync(); err != nil {
			return r, err
		}
	}
	l.seq, l.prev = r.Seq, r.Hash
	return r, nil
}

// Close closes the log file.
func (l *Logger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.f.Close()
}

// Result is the outcome of a good verify.
type Result struct {
	Records int
	LastSeq int64
	Head    string
}

// BrokenError tells where and why the chain breaks.
type BrokenError struct {
	Line   int
	Reason string
}

func (e *BrokenError) Error() string {
	return fmt.Sprintf("BROKEN at line %d: %s", e.Line, e.Reason)
}

// VerifyFile verifies the log at path.
func VerifyFile(path string) (Result, error) {
	f, err := os.Open(path)
	if err != nil {
		return Result{Head: ZeroHash}, err
	}
	defer f.Close()
	return Verify(f)
}

// Verify checks seq, prev_hash, and hash of every line.
func Verify(rd io.Reader) (Result, error) {
	res := Result{Head: ZeroHash}
	br := bufio.NewReader(rd)
	for line := 1; ; line++ {
		b, readErr := br.ReadBytes('\n')
		if readErr != nil && readErr != io.EOF {
			return res, readErr
		}
		if len(b) == 0 && readErr == io.EOF {
			return res, nil
		}
		if reason := checkLine(&res, bytes.TrimRight(b, "\r\n")); reason != "" {
			return res, &BrokenError{line, reason}
		}
		if readErr == io.EOF {
			return res, nil
		}
	}
}

// checkLine checks one line against the chain so far and moves the chain on.
func checkLine(res *Result, b []byte) string {
	var r Record
	if json.Unmarshal(b, &r) != nil {
		return "bad json"
	}
	if r.Seq != res.LastSeq+1 {
		return "seq gap"
	}
	if r.PrevHash != res.Head {
		return "prev_hash mismatch"
	}
	if h, err := hashOf(r); err != nil || h != r.Hash {
		return "hash mismatch"
	}
	res.Records++
	res.LastSeq = r.Seq
	res.Head = r.Hash
	return ""
}
