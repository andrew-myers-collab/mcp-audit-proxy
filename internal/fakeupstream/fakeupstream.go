// Package fakeupstream is a simulated MCP server for tests and the demo. All data is synthetic.
package fakeupstream

import (
	"encoding/json"
	"fmt"
	"net/http"
)

// Tools lists the tool names that the fake server offers.
var Tools = []string{"get_item", "list_orders", "delete_order", "echo"}

// SessionID is the fake session id sent on initialize.
const SessionID = "demo-session-0001"

// progress is the message sent before the response in SSE mode.
const progress = `{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":"demo","progress":1,"total":2}}`

type server struct{ sse bool }

// New returns the fake server. With sse true it answers as text/event-stream.
func New(sse bool) http.Handler { return &server{sse: sse} }

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
		Params struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		} `json:"params"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if req.ID == nil {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	resp := map[string]any{"jsonrpc": "2.0", "id": req.ID}
	if result, ok := answer(req.Method, req.Params.Name, req.Params.Arguments); ok {
		resp["result"] = result
	} else {
		resp["error"] = map[string]any{"code": -32601, "message": "method not found"}
	}
	body, err := json.Marshal(resp)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if req.Method == "initialize" {
		w.Header().Set("Mcp-Session-Id", SessionID)
	}
	if !s.sse {
		w.Header().Set("Content-Type", "application/json")
		w.Write(body)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	fmt.Fprintf(w, "event: message\ndata: %s\n\nevent: message\ndata: %s\n\n", progress, body)
}

// answer returns the result for a method, or false for an unknown method.
func answer(method, tool string, args json.RawMessage) (any, bool) {
	switch method {
	case "initialize":
		return map[string]any{
			"protocolVersion": "2025-11-25",
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": "fake-upstream", "version": "0.1.0"},
		}, true
	case "ping":
		return map[string]any{}, true
	case "tools/list":
		tools := make([]any, 0, len(Tools))
		for _, n := range Tools {
			tools = append(tools, map[string]any{"name": n, "description": "Demo tool " + n, "inputSchema": map[string]any{"type": "object"}})
		}
		return map[string]any{"tools": tools}, true
	case "tools/call":
		switch tool {
		case "echo":
			if len(args) == 0 {
				args = json.RawMessage("{}")
			}
			return text(string(args), false), true
		case "get_item":
			return text(`{"item":"DEMO-1001","name":"Demo widget","on_hand":42}`, false), true
		case "list_orders":
			return text(`{"orders":["DEMO-ORD-1","DEMO-ORD-2"]}`, false), true
		case "delete_order":
			return text("order deleted", false), true
		default:
			return text("unknown tool: "+tool, true), true
		}
	}
	return nil, false
}

// text builds a tool result with one text content item.
func text(s string, isError bool) map[string]any {
	return map[string]any{"content": []any{map[string]any{"type": "text", "text": s}}, "isError": isError}
}
