package replay

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/kgeg401/mcp-guard/internal/audit"
)

func TestFindEventInJSONLVerifiesHash(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.jsonl")

	event := audit.Event{
		EventID:           "evt-1",
		Timestamp:         time.Now().UTC(),
		ClientID:          "client",
		Server:            "local",
		Tool:              "http.fetch",
		Decision:          "allow",
		Reason:            "allowed",
		LatencyMS:         12,
		ArgHash:           "abcd",
		RedactionsApplied: 1,
		RequestExcerpt:    "request",
		ResponseExcerpt:   "response",
	}
	if err := event.StampHash(); err != nil {
		t.Fatalf("stamp hash: %v", err)
	}

	bytes, err := json.Marshal(event)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	if err := os.WriteFile(logPath, append(bytes, '\n'), 0o644); err != nil {
		t.Fatalf("write log: %v", err)
	}

	found, err := FindEventInJSONL(logPath, "evt-1")
	if err != nil {
		t.Fatalf("find event: %v", err)
	}

	if found.EventID != "evt-1" {
		t.Fatalf("expected evt-1, got %s", found.EventID)
	}
}
