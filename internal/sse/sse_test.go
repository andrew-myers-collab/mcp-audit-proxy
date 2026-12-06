package sse

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

const progress = `{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":"p","progress":1}}`

func read(t *testing.T, stream, id string) (string, int, error) {
	t.Helper()
	msg, dropped, err := ReadResponse(strings.NewReader(stream), json.RawMessage(id))
	return string(msg), dropped, err
}

func TestSingleEvent(t *testing.T) {
	resp := `{"jsonrpc":"2.0","id":1,"result":{}}`
	msg, dropped, err := read(t, "event: message\ndata: "+resp+"\n\n", "1")
	if err != nil || msg != resp || dropped != 0 {
		t.Errorf("got %q, %d, %v", msg, dropped, err)
	}
}

func TestMultiLineData(t *testing.T) {
	stream := "data: {\"jsonrpc\":\"2.0\",\r\ndata: \"id\":1,\r\ndata:\"result\":{\"ok\":true}}\r\n\r\n"
	want := "{\"jsonrpc\":\"2.0\",\n\"id\":1,\n\"result\":{\"ok\":true}}"
	msg, _, err := read(t, stream, "1")
	if err != nil || msg != want {
		t.Errorf("got %q, %v", msg, err)
	}
}

func TestProgressDroppedAndCounted(t *testing.T) {
	resp := `{"jsonrpc":"2.0","id":1,"result":{"done":true}}`
	stream := ": keep-alive comment\n\n" + "event: message\ndata: " + progress + "\n\n" + "id: 9\ndata: " + resp + "\n\n"
	msg, dropped, err := read(t, stream, "1")
	if err != nil || msg != resp || dropped != 1 {
		t.Errorf("got %q, %d, %v", msg, dropped, err)
	}
}

func TestStreamEndsWithoutResponse(t *testing.T) {
	_, dropped, err := read(t, "data: "+progress+"\n\n", "1")
	if !errors.Is(err, ErrNoResponse) || dropped != 1 {
		t.Errorf("got %d, %v", dropped, err)
	}
	// An event without its closing blank line is incomplete and does not count.
	_, _, err = read(t, `data: {"jsonrpc":"2.0","id":1,"result":{}}`+"\n", "1")
	if !errors.Is(err, ErrNoResponse) {
		t.Errorf("unterminated event: got %v", err)
	}
}

func TestIDMatchByNumberAndString(t *testing.T) {
	asString := `{"jsonrpc":"2.0","id":"7","result":{"kind":"string"}}`
	asNumber := `{"jsonrpc":"2.0","id":7,"result":{"kind":"number"}}`
	cases := []struct{ name, id, first, want string }{
		{"number", "7", asString, asNumber},
		{"string", `"7"`, asNumber, asString},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			stream := "data: " + c.first + "\n\ndata: " + c.want + "\n\n"
			msg, dropped, err := read(t, stream, c.id)
			if err != nil || msg != c.want || dropped != 1 {
				t.Errorf("got %q, %d, %v", msg, dropped, err)
			}
		})
	}
}
