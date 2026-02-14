package audit

import (
	"fmt"

	"github.com/kgeg401/mcp-guard/internal/config"
)

type Sink interface {
	Write(Event) error
	Close() error
}

func NewSink(cfg config.Audit) (Sink, error) {
	switch cfg.Sink {
	case "jsonl":
		return NewJSONLSink(cfg.Path, cfg.StoreDenied)
	case "sqlite":
		return NewSQLiteSink(cfg.Path, cfg.StoreDenied)
	default:
		return nil, fmt.Errorf("unsupported audit sink %q", cfg.Sink)
	}
}
