package audit

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

type JSONLSink struct {
	file        *os.File
	storeDenied bool
	mu          sync.Mutex
}

func NewJSONLSink(path string, storeDenied bool) (*JSONLSink, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, fmt.Errorf("create log dir: %w", err)
	}

	file, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return nil, err
	}

	return &JSONLSink{file: file, storeDenied: storeDenied}, nil
}

func (s *JSONLSink) Write(event Event) error {
	if event.Decision == "deny" && !s.storeDenied {
		return nil
	}

	if err := event.StampHash(); err != nil {
		return err
	}

	payload, err := json.Marshal(event)
	if err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if _, err := s.file.Write(payload); err != nil {
		return err
	}
	if _, err := s.file.Write([]byte("\n")); err != nil {
		return err
	}
	return nil
}

func (s *JSONLSink) Close() error {
	if s.file == nil {
		return nil
	}
	return s.file.Close()
}
