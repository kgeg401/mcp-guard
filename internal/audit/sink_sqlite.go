package audit

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"

	_ "modernc.org/sqlite"
)

type SQLiteSink struct {
	db          *sql.DB
	storeDenied bool
}

func NewSQLiteSink(path string, storeDenied bool) (*SQLiteSink, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, fmt.Errorf("create sqlite dir: %w", err)
	}

	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}

	schema := `
CREATE TABLE IF NOT EXISTS audit_events (
    event_id TEXT PRIMARY KEY,
    timestamp TEXT NOT NULL,
    client_id TEXT NOT NULL,
    server TEXT NOT NULL,
    tool TEXT NOT NULL,
    decision TEXT NOT NULL,
    reason TEXT NOT NULL,
    latency_ms INTEGER NOT NULL,
    arg_hash TEXT NOT NULL,
    redactions_applied INTEGER NOT NULL,
    request_excerpt TEXT NOT NULL,
    response_excerpt TEXT NOT NULL,
    event_hash TEXT NOT NULL
);`

	if _, err := db.Exec(schema); err != nil {
		_ = db.Close()
		return nil, err
	}

	return &SQLiteSink{db: db, storeDenied: storeDenied}, nil
}

func (s *SQLiteSink) Write(event Event) error {
	if event.Decision == "deny" && !s.storeDenied {
		return nil
	}

	if err := event.StampHash(); err != nil {
		return err
	}

	_, err := s.db.Exec(
		`INSERT INTO audit_events (
            event_id, timestamp, client_id, server, tool, decision, reason,
            latency_ms, arg_hash, redactions_applied, request_excerpt, response_excerpt, event_hash
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		event.EventID,
		event.Timestamp.UTC().Format("2006-01-02T15:04:05.000Z07:00"),
		event.ClientID,
		event.Server,
		event.Tool,
		event.Decision,
		event.Reason,
		event.LatencyMS,
		event.ArgHash,
		event.RedactionsApplied,
		event.RequestExcerpt,
		event.ResponseExcerpt,
		event.EventHash,
	)
	return err
}

func (s *SQLiteSink) Close() error {
	if s.db == nil {
		return nil
	}
	return s.db.Close()
}
