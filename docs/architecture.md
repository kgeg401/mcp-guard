# Architecture

## Data flow

1. Client sends JSON-RPC request to `mcp-guard`.
2. Proxy extracts tool + args and evaluates policy.
3. If denied, proxy returns JSON-RPC error and writes deny audit event.
4. If allowed, proxy applies rate-limit checks.
5. If rate limit passes, proxy forwards request to upstream MCP server.
6. Proxy receives upstream response, redacts excerpts, and writes audit event.
7. Client receives upstream response.

## Components

- `cmd/mcp-guard`: CLI entrypoints (`run`, `validate`, `replay`, `policy test`)
- `internal/config`: strict config loading and validation
- `internal/jsonrpc`: JSON-RPC framing and parsing helpers
- `internal/policy`: deterministic tool/arg rule engine
- `internal/ratelimit`: per-tool/per-client limiter manager
- `internal/redact`: regex redaction layer
- `internal/audit`: JSONL/SQLite sinks + event hashing
- `internal/proxy`: session loop and timeout handling
- `internal/replay`: replay lookup and integrity verification

## Runtime model

`mcp-guard run` starts an upstream subprocess in stdio mode and bridges:

- client stdin/stdout <-> guard session <-> upstream stdin/stdout

Guard intercepts request-side frames for policy/rate checks and response-side frames for latency/audit capture.

## Failure behavior

- Policy violation -> immediate deny response (`-32010`)
- Rate limit violation -> immediate deny response (`-32011`)
- Upstream timeout -> retryable error response (`-32012`)
- Malformed JSON-RPC -> parse error response (`-32700`)
- Audit sink write error -> fail-closed if `defaults.fail_closed=true`
