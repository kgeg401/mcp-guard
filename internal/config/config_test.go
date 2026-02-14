package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadValidConfig(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "mcp-guard.yaml")

	content := `version: 1
servers:
  local:
    command: test-server
    args: ["--stdio"]
    timeout_ms: 1000
    framing: content_length
policies:
  allow_tools: ["tools/call", "http.fetch"]
  deny_tools: ["filesystem.delete"]
  arg_rules:
    - tool: http.fetch
      path: url
      op: regex
      value: '^https://example\\.com/'
  max_payload_bytes: 4096
redaction:
  patterns: ['(?i)api[_-]?key\\s*[:=]\\s*[A-Za-z0-9_-]+']
  replace_with: "[REDACTED]"
rate_limits:
  - tool: "*"
    client: "*"
    rps: 20
    burst: 20
audit:
  sink: jsonl
  path: logs/session.jsonl
  store_denied: true
defaults:
  deny_unknown_tools: true
  fail_closed: true
  server: local
  request_excerpt_bytes: 512
  response_excerpt_bytes: 512
`

	if err := os.WriteFile(cfgPath, []byte(content), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}

	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}

	if cfg.Defaults.Server != "local" {
		t.Fatalf("expected defaults.server=local, got %q", cfg.Defaults.Server)
	}
}

func TestLoadRejectsUnknownField(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "mcp-guard.yaml")

	content := `version: 1
servers:
  local:
    command: test-server
    timeout_ms: 1000
policies:
  allow_tools: []
  deny_tools: []
  arg_rules: []
  max_payload_bytes: 4096
redaction:
  patterns: []
  replace_with: "[REDACTED]"
rate_limits: []
audit:
  sink: jsonl
  path: logs/session.jsonl
  store_denied: true
defaults:
  deny_unknown_tools: true
  fail_closed: true
  request_excerpt_bytes: 512
  response_excerpt_bytes: 512
unexpected_key: true
`

	if err := os.WriteFile(cfgPath, []byte(content), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}

	if _, err := Load(cfgPath); err == nil {
		t.Fatalf("expected unknown field error")
	}
}
