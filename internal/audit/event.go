package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"
)

type Event struct {
	EventID           string    `json:"event_id"`
	Timestamp         time.Time `json:"timestamp"`
	ClientID          string    `json:"client_id"`
	Server            string    `json:"server"`
	Tool              string    `json:"tool"`
	Decision          string    `json:"decision"`
	Reason            string    `json:"reason"`
	LatencyMS         int64     `json:"latency_ms"`
	ArgHash           string    `json:"arg_hash"`
	RedactionsApplied int       `json:"redactions_applied"`
	RequestExcerpt    string    `json:"request_excerpt"`
	ResponseExcerpt   string    `json:"response_excerpt"`
	EventHash         string    `json:"event_hash,omitempty"`
}

func (e *Event) StampHash() error {
	copy := *e
	copy.EventHash = ""

	bytes, err := json.Marshal(copy)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(bytes)
	e.EventHash = hex.EncodeToString(digest[:])
	return nil
}

func (e Event) HashMatches() bool {
	if e.EventHash == "" {
		return false
	}
	copy := e
	expected := copy.EventHash
	copy.EventHash = ""

	bytes, err := json.Marshal(copy)
	if err != nil {
		return false
	}
	digest := sha256.Sum256(bytes)
	return expected == hex.EncodeToString(digest[:])
}
