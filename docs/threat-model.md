# Threat Model

## Assets

- Tool invocation boundaries (prevent unsafe calls)
- Sensitive tokens in payload excerpts
- Integrity of audit logs

## Threats and controls

1. Unauthorized tool invocation
- Threat: client invokes destructive tools
- Control: `deny_tools`, allowlist enforcement, deny unknown tools

2. Argument abuse
- Threat: valid tool called with unsafe args
- Control: `arg_rules` with deterministic ops (`eq`, `in`, `regex`, etc.)

3. Secret leakage in logs
- Threat: API keys/tokens stored in plain text excerpts
- Control: regex redaction before write, replacement token, excerpt size limits

4. Request flooding
- Threat: burst requests overload upstream
- Control: per-tool/per-client token-bucket rate limits

5. Upstream hang
- Threat: blocked requests never return
- Control: request timeout with retryable error and timeout audit reason

6. Audit tampering
- Threat: log lines altered post-write
- Control: per-event SHA-256 `event_hash`, replay-time integrity verification

## Trust boundaries

- Untrusted: incoming client payloads
- Semi-trusted: upstream MCP server outputs
- Trusted: local guard process and policy config (if file permissions are protected)

## Out of scope (v1)

- Distributed trust/attestation
- Remote control-plane authz
- External SIEM signing pipelines
