package redact

import (
	"strings"
	"testing"
	"time"

	"github.com/kgeg401/mcp-guard/internal/config"
)

func TestRedactorMasksSecrets(t *testing.T) {
	redactor, err := New(config.Redaction{
		Patterns:    []string{`(?i)api[_-]?key\s*[:=]\s*[A-Za-z0-9_-]+`, `(?i)bearer\s+[A-Za-z0-9._-]+`},
		ReplaceWith: "[REDACTED]",
	})
	if err != nil {
		t.Fatalf("new redactor: %v", err)
	}

	input := "api_key=abc123 and Authorization: Bearer token123"
	output, count := redactor.Apply(input)

	if count != 2 {
		t.Fatalf("expected 2 replacements, got %d", count)
	}
	if strings.Contains(strings.ToLower(output), "abc123") || strings.Contains(strings.ToLower(output), "token123") {
		t.Fatalf("output still leaks secret: %s", output)
	}
}

func TestRedactorPathologicalPatternCompletes(t *testing.T) {
	redactor, err := New(config.Redaction{
		Patterns:    []string{`(a+)+`},
		ReplaceWith: "[X]",
	})
	if err != nil {
		t.Fatalf("new redactor: %v", err)
	}

	input := strings.Repeat("a", 100_000)
	start := time.Now()
	_, _ = redactor.Apply(input)
	if time.Since(start) > 500*time.Millisecond {
		t.Fatalf("redaction took too long")
	}
}
