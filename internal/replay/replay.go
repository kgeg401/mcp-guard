package replay

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"github.com/kgeg401/mcp-guard/internal/audit"
)

func FindEventInJSONL(path string, eventID string) (audit.Event, error) {
	file, err := os.Open(path)
	if err != nil {
		return audit.Event{}, err
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}

		var event audit.Event
		if err := json.Unmarshal(line, &event); err != nil {
			return audit.Event{}, fmt.Errorf("invalid log entry: %w", err)
		}

		if event.EventID == eventID {
			if !event.HashMatches() {
				return audit.Event{}, errors.New("event hash mismatch")
			}
			return event, nil
		}
	}

	if err := scanner.Err(); err != nil {
		return audit.Event{}, err
	}
	return audit.Event{}, fmt.Errorf("event_id %q not found", eventID)
}
