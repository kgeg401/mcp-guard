package ratelimit

import (
	"testing"

	"github.com/kgeg401/mcp-guard/internal/config"
)

func TestRateLimitAllowsAndBlocks(t *testing.T) {
	manager, err := NewManager([]config.RateLimitRule{
		{
			Tool:   "http.fetch",
			Client: "client-a",
			RPS:    1,
			Burst:  1,
		},
	})
	if err != nil {
		t.Fatalf("new manager: %v", err)
	}

	if !manager.Allow("client-a", "http.fetch") {
		t.Fatalf("expected first request allowed")
	}

	if manager.Allow("client-a", "http.fetch") {
		t.Fatalf("expected second immediate request blocked")
	}
}
