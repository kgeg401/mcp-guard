package policy

import (
	"testing"

	"github.com/kgeg401/mcp-guard/internal/config"
)

func TestEngineAllowAndDeny(t *testing.T) {
	engine, err := NewEngine(config.Policies{
		AllowTools:      []string{"http.fetch", "filesystem.read"},
		DenyTools:       []string{"filesystem.delete"},
		MaxPayloadBytes: 1024,
	}, config.Defaults{DenyUnknownTools: true})
	if err != nil {
		t.Fatalf("new engine: %v", err)
	}

	allow := engine.Evaluate(Input{Tool: "http.fetch", Arguments: map[string]any{"url": "https://example.com"}, PayloadSize: 100})
	if !allow.Allowed {
		t.Fatalf("expected allow, got %v", allow)
	}

	deny := engine.Evaluate(Input{Tool: "filesystem.delete", Arguments: map[string]any{}, PayloadSize: 100})
	if deny.Allowed {
		t.Fatalf("expected deny, got %v", deny)
	}

	unknown := engine.Evaluate(Input{Tool: "unknown.tool", Arguments: map[string]any{}, PayloadSize: 100})
	if unknown.Allowed {
		t.Fatalf("expected unknown tool deny, got %v", unknown)
	}
}

func TestEngineArgRules(t *testing.T) {
	engine, err := NewEngine(config.Policies{
		AllowTools: []string{"http.fetch"},
		ArgRules: []config.ArgRule{
			{
				Tool:  "http.fetch",
				Path:  "url",
				Op:    "regex",
				Value: `^https://example\.com/`,
			},
			{
				Tool:  "http.fetch",
				Path:  "method",
				Op:    "in",
				Value: []any{"GET", "POST"},
			},
		},
		MaxPayloadBytes: 2048,
	}, config.Defaults{DenyUnknownTools: true})
	if err != nil {
		t.Fatalf("new engine: %v", err)
	}

	ok := engine.Evaluate(Input{
		Tool:        "http.fetch",
		Arguments:   map[string]any{"url": "https://example.com/path", "method": "GET"},
		PayloadSize: 200,
	})
	if !ok.Allowed {
		t.Fatalf("expected allow, got %+v", ok)
	}

	badURL := engine.Evaluate(Input{
		Tool:        "http.fetch",
		Arguments:   map[string]any{"url": "https://evil.com", "method": "GET"},
		PayloadSize: 200,
	})
	if badURL.Allowed {
		t.Fatalf("expected deny for url, got %+v", badURL)
	}

	badMethod := engine.Evaluate(Input{
		Tool:        "http.fetch",
		Arguments:   map[string]any{"url": "https://example.com/path", "method": "DELETE"},
		PayloadSize: 200,
	})
	if badMethod.Allowed {
		t.Fatalf("expected deny for method, got %+v", badMethod)
	}
}

func TestEnginePayloadLimit(t *testing.T) {
	engine, err := NewEngine(config.Policies{
		MaxPayloadBytes: 64,
	}, config.Defaults{DenyUnknownTools: false})
	if err != nil {
		t.Fatalf("new engine: %v", err)
	}

	result := engine.Evaluate(Input{Tool: "http.fetch", PayloadSize: 65})
	if result.Allowed {
		t.Fatalf("expected payload deny")
	}
}
