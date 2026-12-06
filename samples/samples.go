// Package samples embeds the sample config and the demo calls. All data is synthetic.
package samples

import _ "embed"

// Config is samples/config.json.
//
//go:embed config.json
var Config []byte

// Calls is samples/calls.jsonl: one JSON-RPC request per line.
// Placeholders such as {{BIG_9000}} are filled at run time by the demo.
//
//go:embed calls.jsonl
var Calls []byte
