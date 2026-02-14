# Benchmark Notes

## Scope

This benchmark focuses on guard overhead for simple allow-path traffic.

## Method

- Local loopback session with in-memory pipes
- Policy: allow-only single tool
- Redaction: 2 regex rules
- Audit sink: JSONL

## Example command

```bash
go test ./internal/proxy -bench . -benchmem
```

## Current target

- p95 added latency under 10ms for simple allow path

## Example reporting table template

| Scenario | p50 (ms) | p95 (ms) | p99 (ms) |
|---|---:|---:|---:|
| Allow path (JSONL sink) | TBD | TBD | TBD |
| Allow path (SQLite sink) | TBD | TBD | TBD |
| Deny path | TBD | TBD | TBD |

Fill these values in release notes from CI benchmark runs.
