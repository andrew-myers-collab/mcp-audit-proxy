# mcp-audit-proxy

[![ci](https://github.com/andrew-myers-collab/mcp-audit-proxy/actions/workflows/ci.yml/badge.svg)](https://github.com/andrew-myers-collab/mcp-audit-proxy/actions/workflows/ci.yml)

## Problem

An MCP server gives an AI model direct access to tools. Most servers have no tool allowlist, no input size limit, and no record of which tool the model called with which arguments. This proxy sits in front of an MCP server over HTTP. It lets only allowed methods and tools through, refuses oversized arguments, and writes a hash-chained call log in which secrets are redacted. It applies the rules below and nothing more: it does not make an MCP server secure or compliant.

## Quick start

You need Go 1.22 or later. There are no third-party modules.

One command, all in one process:

```
go run ./cmd/demo
```

Or two terminals:

```
go run ./cmd/mcp-audit-proxy fake-upstream --listen 127.0.0.1:9000
go run ./cmd/mcp-audit-proxy serve --config samples/config.json
```

Then send a call:

```
curl -s http://127.0.0.1:8787/mcp -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_item","arguments":{"item":"DEMO-1001"}}}'
go run ./cmd/mcp-audit-proxy verify --log audit.jsonl
```

Other commands: `check-config --config C.json`, `fake-upstream --sse` (answers as `text/event-stream`), `version`.

## How it fits

```
MCP client --POST /mcp--> mcp-audit-proxy --POST--> MCP server (upstream)
                               |
                               +--> audit.jsonl (one hash-chained line per POST)
```

The proxy handles the MCP Streamable HTTP transport: one JSON-RPC 2.0 message per POST. The upstream can answer as `application/json` or as `text/event-stream`. For a stream, the proxy reads events up to the response with the same `id` and returns that response as JSON.

## Config keys

| Key | Meaning |
|---|---|
| `listen` | Address of the proxy. A non-loopback address needs `"allow_non_loopback": true`. |
| `path` | The MCP path. Other paths get 404 and no log record. |
| `upstream` | URL of the MCP server (`http` or `https`). |
| `log` | Path of the JSON-lines call log. |
| `allow_methods` | JSON-RPC methods that may pass. |
| `allow_tools` | Tool names that `tools/call` may use. `tools/list` replies show only these. |
| `allowed_origins` | Values of the `Origin` header that may pass. No `Origin` header also passes. |
| `max_body_bytes`, `max_arg_bytes`, `max_string_bytes`, `max_depth` | Size and nesting limits. |
| `redact_keys` | Key parts for rule R0. |
| `extra_patterns` | More redaction patterns (Go regexp syntax), rules R6, R7, ... |
| `upstream_timeout_ms` | Time limit for one upstream call. |
| `log_results` | When false, `result` in the log is null. |
| `max_logged_result_bytes` | Longer logged results are cut. |
| `sync` | Call `fsync` after each log line. |

`check-config` reports these errors, one `CFGnnn message` line each:

| ID | Problem |
|---|---|
| CFG001 | The file is not JSON, or a value has the wrong type. |
| CFG002 | Unknown key. |
| CFG003 | Bad URL, path, or listen address. |
| CFG004 | A limit is 0 or less. |
| CFG005 | A pattern in `extra_patterns` does not compile. |
| CFG006 | `allow_tools` is empty while `tools/call` is allowed. |

## Rules

The proxy applies the rules in this order. Every POST to `path` writes exactly one log record, also when the proxy blocks it.

| ID | Condition | HTTP status | JSON-RPC code |
|---|---|---|---|
| PRX001 | Method is not POST | 405, `Allow: POST` | none |
| PRX002 | `Origin` present and not in `allowed_origins` | 403 | none |
| PRX003 | Body longer than `max_body_bytes` | 413 | none |
| PRX004 | Not one JSON object: bad JSON, a batch array, no `"jsonrpc":"2.0"`, bad `id` | 400 | -32700 or -32600 |
| PRX005 | Method not in `allow_methods` | 200 | -32601 |
| PRX006 | `tools/call` with a tool not in `allow_tools` | 200 | -32001 |
| PRX007 | `arguments` over `max_arg_bytes`, a string over `max_string_bytes`, or nesting over `max_depth` | 200 | -32002 (message names the limit) |
| PRX008 | Upstream unreachable, timeout, non-2xx, bad reply, or stream end with no response | 502 | -32003 |

Forwarding copies the request headers `Content-Type`, `Accept` (default `application/json, text/event-stream`), `MCP-Protocol-Version`, `Mcp-Session-Id`, and `Authorization`. It copies back `Mcp-Session-Id` and `MCP-Protocol-Version`. A notification (no `id`) gets the upstream status, normally 202, and no body. The proxy does not change forwarded bytes, with two exceptions: a stream reply becomes one JSON reply, and a `tools/list` reply loses the tools that are not allowed. For PRX008 the upstream body does not go to the client.

## Redaction rules and their limits

Redaction applies to the log only, never to forwarded traffic. The proxy redacts a deep copy of `args` and `result`.

| ID | Match | Replacement |
|---|---|---|
| R0 | Object key whose lowercase form contains a `redact_keys` entry, at any depth and for any value type | `"[REDACTED]"` |
| R1 | `(?i)bearer\s+[A-Za-z0-9\-._~+/]+=*` | `[REDACTED:R1]` |
| R2 | `eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}` (JWT form) | `[REDACTED:R2]` |
| R3 | `\b(AKIA\|ASIA)[0-9A-Z]{16}\b` (cloud access key id form) | `[REDACTED:R3]` |
| R4 | PEM private key block | `[REDACTED:R4]` |
| R5 | `(?i)\b(password\|passwd\|pwd\|secret\|token\|api[_-]?key)\s*[:=]\s*[^\s&;,"']+` | `<name>=[REDACTED:R5]` |
| R6, R7, ... | `extra_patterns`, in order | `[REDACTED:Rn]` |

Limits:

- Patterns find only the secret forms above. An unknown token format passes into the log.
- R0 works on JSON object keys. When a tool returns JSON as text inside a string, a secret under a key in that text is not found by R0. R5 finds it only in the `name=value` or `name: value` form.
- The `Authorization` header and session ids are never written to the log.

## Log format and hash chain

One JSON object per line, with the fields in this order: `seq`, `time` (RFC 3339 UTC, milliseconds), `client` (IP only), `method`, `id`, `tool`, `decision` (`forwarded`, `blocked`, `error`), `rule`, `args`, `result`, `result_truncated`, `is_error`, `dropped_stream_messages`, `http_status`, `duration_ms`, `prev_hash`, `hash`.

For a JSON-RPC error reply from the upstream, `result` holds the error object. For other methods than `tools/call`, `args` holds `params`.

- `prev_hash` of record 1 is 64 zeros. Each later `prev_hash` is the `hash` of the record before it.
- `hash` is the hex SHA-256 of `prev_hash + "\n" + body`. The body is the record JSON without the `hash` field.
- `args`, `result`, and `id` are stored in a canonical form: decoded with numbers kept as written, then encoded with sorted keys and no spaces.
- A mutex serializes appends. With `"sync": true`, each line goes to disk before the reply goes to the client.
- At `serve` start, the proxy verifies the existing log and continues its `seq` and `hash`. A log that fails verify stops the start (exit 2). With `--new-log`, the proxy renames it to `<log>.broken-<n>` and starts a new log.

The hash chain shows an edit, a deleted line, or a changed order only when you keep the head hash somewhere else. A person who can write the file can also write a complete new chain. The log is not tamper-proof.

## Verify

```
go run ./cmd/mcp-audit-proxy verify --log audit.jsonl
```

Output is `OK <n> records, head <hash>` (exit 0) or `BROKEN at line <n>: <reason>` (exit 1), with the reason `bad json`, `seq gap`, `prev_hash mismatch`, or `hash mismatch`. Exit 2 means that the file cannot be read. Write the head hash to a different system, for example a ticket or a second log host, to make later edits visible.

## Sample output

This is the output of `go run ./cmd/demo`. The GitHub Actions workflow ran the demo on Linux and Windows on 2026-12-06 and printed these lines; it uploads the output as `demo-output.txt`. The GitHub log viewer masks part of the record line of call 6, so that line is shown here as the code writes it. Time and hash values change on each run and are shown as `...` here.

```
1 initialize -> forwarded
2 tools/list -> forwarded (3 of 4 tools shown)
3 tools/call get_item -> forwarded
4 tools/call delete_order -> blocked PRX006
5 tools/call echo (9000-byte arg) -> blocked PRX007
6 tools/call echo (password and bearer token in args) -> forwarded, logged redacted
7 resources/list -> blocked PRX005
{"seq":6,"time":"...","client":"127.0.0.1","method":"tools/call","id":6,"tool":"echo","decision":"forwarded","rule":"","args":{"note":"[REDACTED:R1]","text":"login with password=[REDACTED:R5]"},"result":{"content":[{"text":"{\"note\":\"[REDACTED:R1]\",\"text\":\"login with password=[REDACTED:R5]\"}","type":"text"}],"isError":false},"result_truncated":false,"is_error":false,"dropped_stream_messages":0,"http_status":200,"duration_ms":0,"prev_hash":"...","hash":"..."}
verify: OK 7 records
tampered copy: BROKEN at line 3: hash mismatch
```

The demo writes the tampered copy to `samples/audit_tampered.jsonl` (not committed). `go run ./cmd/demo --sse` runs the same script with a stream upstream.

## Design notes

- Standard library only. No third-party Go module, so there is no dependency to audit or update.
- One message per POST. The MCP Streamable HTTP transport sends one JSON-RPC message per POST. The proxy refuses batches, so each log record matches exactly one decision.
- The log is redacted, the traffic is not. The upstream server must get the real arguments to do its work, and the client must get the real result. Only the stored record must not keep secrets.
- The proxy writes the log record before it sends the reply. If the log write fails, the client gets HTTP 500.
- The simulated upstream (`internal/fakeupstream`) serves `initialize`, `ping`, `tools/list`, and `tools/call` with fixed demo data. In stream mode it sends one `notifications/progress` message before the response.
- Fake secrets in tests and samples are joined from parts at run time, so the files on disk hold no secret-like string.

## Limits

- No stdio transport.
- No GET stream, no server-to-client requests (sampling, elicitation). Notifications inside a reply stream are dropped and counted in `dropped_stream_messages`.
- No JSON-RPC batches (PRX004).
- No authentication, TLS, rate limits, log shipping, or log rotation. The `Authorization` header passes through unchanged.
- Pattern redaction misses secret forms that it does not know.
- `go test` ran only on GitHub Actions, not on the build machine.

All data is synthetic.

## License

MIT. See `LICENSE`.
