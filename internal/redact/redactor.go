package redact

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/kgeg401/mcp-guard/internal/config"
)

type Redactor struct {
	patterns    []*regexp.Regexp
	replacement string
}

func New(cfg config.Redaction) (*Redactor, error) {
	replacement := cfg.ReplaceWith
	if replacement == "" {
		replacement = "[REDACTED]"
	}

	patterns := make([]*regexp.Regexp, 0, len(cfg.Patterns))
	for i, pattern := range cfg.Patterns {
		if strings.TrimSpace(pattern) == "" {
			return nil, fmt.Errorf("redaction.patterns[%d] is empty", i)
		}
		if len(pattern) > 512 {
			return nil, fmt.Errorf("redaction.patterns[%d] exceeds max length 512", i)
		}

		compiled, err := regexp.Compile(pattern)
		if err != nil {
			return nil, fmt.Errorf("redaction.patterns[%d] invalid regex: %w", i, err)
		}
		patterns = append(patterns, compiled)
	}

	return &Redactor{patterns: patterns, replacement: replacement}, nil
}

func (r *Redactor) Apply(text string) (string, int) {
	if len(r.patterns) == 0 || text == "" {
		return text, 0
	}

	output := text
	total := 0
	for _, pattern := range r.patterns {
		count := len(pattern.FindAllStringIndex(output, -1))
		if count > 0 {
			total += count
			output = pattern.ReplaceAllString(output, r.replacement)
		}
	}

	return output, total
}
