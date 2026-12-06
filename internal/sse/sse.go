// Package sse reads a server-sent event stream up to one JSON-RPC response.
package sse

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
)

// ErrNoResponse means the stream ended before the response with the wanted id.
var ErrNoResponse = errors.New("stream ended without a matching response")

// ReadResponse reads events from r until a JSON-RPC response with the given id.
// It returns that message and the number of other messages it dropped.
func ReadResponse(r io.Reader, id json.RawMessage) ([]byte, int, error) {
	want := canon(id)
	br := bufio.NewReader(r)
	var data []string
	dropped := 0
	for {
		line, err := br.ReadString('\n')
		if err == io.EOF {
			// A line or event without its end marker is incomplete: discard it.
			return nil, dropped, ErrNoResponse
		}
		if err != nil {
			return nil, dropped, err
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			if len(data) == 0 {
				continue
			}
			msg := strings.Join(data, "\n")
			data = data[:0]
			if isResponse(msg, want) {
				return []byte(msg), dropped, nil
			}
			dropped++
			continue
		}
		if strings.HasPrefix(line, ":") {
			continue
		}
		name, value, _ := strings.Cut(line, ":")
		if name == "data" {
			data = append(data, strings.TrimPrefix(value, " "))
		}
	}
}

// isResponse reports whether msg is a JSON-RPC response with the wanted id.
func isResponse(msg, want string) bool {
	var m struct {
		ID     json.RawMessage `json:"id"`
		Method *string         `json:"method"`
		Result json.RawMessage `json:"result"`
		Error  json.RawMessage `json:"error"`
	}
	if json.Unmarshal([]byte(msg), &m) != nil {
		return false
	}
	if m.Method != nil || (m.Result == nil && m.Error == nil) || m.ID == nil {
		return false
	}
	return canon(m.ID) == want
}

// canon gives a stable text form of an id, so 1 and "1" stay different.
func canon(raw json.RawMessage) string {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var v any
	if d.Decode(&v) != nil {
		return string(raw)
	}
	b, err := json.Marshal(v)
	if err != nil {
		return string(raw)
	}
	return string(b)
}
