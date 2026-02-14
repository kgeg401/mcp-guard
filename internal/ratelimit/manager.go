package ratelimit

import (
	"fmt"
	"strings"
	"sync"

	"github.com/kgeg401/mcp-guard/internal/config"
	"golang.org/x/time/rate"
)

type Manager struct {
	mu       sync.RWMutex
	limiters map[string]*rate.Limiter
}

func NewManager(rules []config.RateLimitRule) (*Manager, error) {
	manager := &Manager{
		limiters: make(map[string]*rate.Limiter, len(rules)),
	}

	for i, rule := range rules {
		if rule.RPS <= 0 {
			return nil, fmt.Errorf("rate_limits[%d]: rps must be > 0", i)
		}
		if rule.Burst <= 0 {
			return nil, fmt.Errorf("rate_limits[%d]: burst must be > 0", i)
		}

		key := makeKey(rule.Client, rule.Tool)
		manager.limiters[key] = rate.NewLimiter(rate.Limit(rule.RPS), rule.Burst)
	}

	return manager, nil
}

func (m *Manager) Allow(clientID string, tool string) bool {
	if len(m.limiters) == 0 {
		return true
	}

	candidateKeys := []string{
		makeKey(clientID, tool),
		makeKey(clientID, "*"),
		makeKey("*", tool),
		makeKey("*", "*"),
	}

	m.mu.RLock()
	defer m.mu.RUnlock()

	for _, key := range candidateKeys {
		limiter, ok := m.limiters[key]
		if !ok {
			continue
		}
		return limiter.Allow()
	}

	return true
}

func makeKey(clientID, tool string) string {
	normalizedClient := strings.TrimSpace(clientID)
	normalizedTool := strings.TrimSpace(tool)
	if normalizedClient == "" {
		normalizedClient = "*"
	}
	if normalizedTool == "" {
		normalizedTool = "*"
	}
	return normalizedClient + "|" + normalizedTool
}
