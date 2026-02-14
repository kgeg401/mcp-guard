package config

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/go-viper/mapstructure/v2"
	"github.com/spf13/viper"
)

const (
	FramingContentLength = "content_length"
	FramingNewline       = "newline"
)

type Config struct {
	Version    int               `mapstructure:"version"`
	Servers    map[string]Server `mapstructure:"servers"`
	Policies   Policies          `mapstructure:"policies"`
	Redaction  Redaction         `mapstructure:"redaction"`
	RateLimits []RateLimitRule   `mapstructure:"rate_limits"`
	Audit      Audit             `mapstructure:"audit"`
	Defaults   Defaults          `mapstructure:"defaults"`
}

type Server struct {
	Command   string            `mapstructure:"command"`
	Args      []string          `mapstructure:"args"`
	Env       map[string]string `mapstructure:"env"`
	TimeoutMS int               `mapstructure:"timeout_ms"`
	Framing   string            `mapstructure:"framing"`
	ClientID  string            `mapstructure:"client_id"`
}

type Policies struct {
	AllowTools      []string  `mapstructure:"allow_tools"`
	DenyTools       []string  `mapstructure:"deny_tools"`
	ArgRules        []ArgRule `mapstructure:"arg_rules"`
	MaxPayloadBytes int       `mapstructure:"max_payload_bytes"`
}

type ArgRule struct {
	Tool  string `mapstructure:"tool"`
	Path  string `mapstructure:"path"`
	Op    string `mapstructure:"op"`
	Value any    `mapstructure:"value"`
}

type Redaction struct {
	Patterns    []string `mapstructure:"patterns"`
	ReplaceWith string   `mapstructure:"replace_with"`
}

type RateLimitRule struct {
	Tool   string  `mapstructure:"tool"`
	Client string  `mapstructure:"client"`
	RPS    float64 `mapstructure:"rps"`
	Burst  int     `mapstructure:"burst"`
}

type Audit struct {
	Sink        string `mapstructure:"sink"`
	Path        string `mapstructure:"path"`
	StoreDenied bool   `mapstructure:"store_denied"`
}

type Defaults struct {
	DenyUnknownTools     bool   `mapstructure:"deny_unknown_tools"`
	FailClosed           bool   `mapstructure:"fail_closed"`
	Server               string `mapstructure:"server"`
	RequestExcerptBytes  int    `mapstructure:"request_excerpt_bytes"`
	ResponseExcerptBytes int    `mapstructure:"response_excerpt_bytes"`
}

func Load(path string) (Config, error) {
	v := viper.New()
	v.SetConfigFile(path)

	if err := v.ReadInConfig(); err != nil {
		return Config{}, fmt.Errorf("read config: %w", err)
	}

	cfg := defaultConfig()
	decoder, err := mapstructure.NewDecoder(&mapstructure.DecoderConfig{
		ErrorUnused:          true,
		WeaklyTypedInput:     true,
		Result:               &cfg,
		TagName:              "mapstructure",
		IgnoreUntaggedFields: false,
	})
	if err != nil {
		return Config{}, fmt.Errorf("create decoder: %w", err)
	}

	if err := decoder.Decode(v.AllSettings()); err != nil {
		return Config{}, fmt.Errorf("decode config: %w", err)
	}

	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}

	return cfg, nil
}

func defaultConfig() Config {
	return Config{
		Version: 1,
		Redaction: Redaction{
			ReplaceWith: "[REDACTED]",
		},
		Audit: Audit{
			Sink:        "jsonl",
			Path:        "logs/session.jsonl",
			StoreDenied: true,
		},
		Defaults: Defaults{
			DenyUnknownTools:     true,
			FailClosed:           true,
			RequestExcerptBytes:  512,
			ResponseExcerptBytes: 512,
		},
	}
}

func (c Config) Validate() error {
	if c.Version <= 0 {
		return errors.New("version must be > 0")
	}

	if len(c.Servers) == 0 {
		return errors.New("at least one server must be configured")
	}

	for name, server := range c.Servers {
		if strings.TrimSpace(name) == "" {
			return errors.New("server name cannot be empty")
		}
		if strings.TrimSpace(server.Command) == "" {
			return fmt.Errorf("server %q: command is required", name)
		}
		if server.TimeoutMS <= 0 {
			return fmt.Errorf("server %q: timeout_ms must be > 0", name)
		}

		framing := strings.TrimSpace(server.Framing)
		if framing == "" {
			framing = FramingContentLength
		}
		if framing != FramingContentLength && framing != FramingNewline {
			return fmt.Errorf("server %q: framing must be %q or %q", name, FramingContentLength, FramingNewline)
		}

		if strings.TrimSpace(server.ClientID) == "" {
			c.Servers[name] = Server{
				Command:   server.Command,
				Args:      server.Args,
				Env:       server.Env,
				TimeoutMS: server.TimeoutMS,
				Framing:   framing,
				ClientID:  "local-client",
			}
		}
	}

	if c.Defaults.Server != "" {
		if _, ok := c.Servers[c.Defaults.Server]; !ok {
			return fmt.Errorf("defaults.server %q not found in servers", c.Defaults.Server)
		}
	}

	if c.Policies.MaxPayloadBytes <= 0 {
		return errors.New("policies.max_payload_bytes must be > 0")
	}

	validOps := map[string]struct{}{
		"eq": {}, "neq": {}, "in": {}, "not_in": {}, "regex": {}, "exists": {}, "not_exists": {},
	}
	for i, rule := range c.Policies.ArgRules {
		if strings.TrimSpace(rule.Tool) == "" {
			return fmt.Errorf("policies.arg_rules[%d]: tool is required", i)
		}
		if strings.TrimSpace(rule.Op) == "" {
			return fmt.Errorf("policies.arg_rules[%d]: op is required", i)
		}
		if _, ok := validOps[strings.ToLower(rule.Op)]; !ok {
			return fmt.Errorf("policies.arg_rules[%d]: unsupported op %q", i, rule.Op)
		}
	}

	if len(c.Redaction.Patterns) > 64 {
		return errors.New("redaction.patterns must be <= 64")
	}
	for i, pattern := range c.Redaction.Patterns {
		if len(pattern) > 512 {
			return fmt.Errorf("redaction.patterns[%d] exceeds max length 512", i)
		}
	}

	if c.Audit.Sink != "jsonl" && c.Audit.Sink != "sqlite" {
		return fmt.Errorf("audit.sink must be \"jsonl\" or \"sqlite\", got %q", c.Audit.Sink)
	}
	if strings.TrimSpace(c.Audit.Path) == "" {
		return errors.New("audit.path is required")
	}

	for i, rule := range c.RateLimits {
		if strings.TrimSpace(rule.Tool) == "" {
			return fmt.Errorf("rate_limits[%d].tool is required", i)
		}
		if strings.TrimSpace(rule.Client) == "" {
			return fmt.Errorf("rate_limits[%d].client is required", i)
		}
		if rule.RPS <= 0 {
			return fmt.Errorf("rate_limits[%d].rps must be > 0", i)
		}
		if rule.Burst <= 0 {
			return fmt.Errorf("rate_limits[%d].burst must be > 0", i)
		}
	}

	if c.Defaults.RequestExcerptBytes <= 0 {
		return errors.New("defaults.request_excerpt_bytes must be > 0")
	}
	if c.Defaults.ResponseExcerptBytes <= 0 {
		return errors.New("defaults.response_excerpt_bytes must be > 0")
	}

	return nil
}

func (c Config) SelectServer(name string) (string, Server, error) {
	if name != "" {
		server, ok := c.Servers[name]
		if !ok {
			return "", Server{}, fmt.Errorf("server %q not found", name)
		}
		if server.Framing == "" {
			server.Framing = FramingContentLength
		}
		if server.ClientID == "" {
			server.ClientID = "local-client"
		}
		return name, server, nil
	}

	if c.Defaults.Server != "" {
		server := c.Servers[c.Defaults.Server]
		if server.Framing == "" {
			server.Framing = FramingContentLength
		}
		if server.ClientID == "" {
			server.ClientID = "local-client"
		}
		return c.Defaults.Server, server, nil
	}

	names := make([]string, 0, len(c.Servers))
	for serverName := range c.Servers {
		names = append(names, serverName)
	}
	sort.Strings(names)
	if len(names) == 0 {
		return "", Server{}, errors.New("no servers configured")
	}

	selected := names[0]
	server := c.Servers[selected]
	if server.Framing == "" {
		server.Framing = FramingContentLength
	}
	if server.ClientID == "" {
		server.ClientID = "local-client"
	}
	return selected, server, nil
}

func FormatEnv(env map[string]string) []string {
	out := make([]string, 0, len(env))
	for k, v := range env {
		out = append(out, fmt.Sprintf("%s=%s", k, v))
	}
	sort.Strings(out)
	return out
}
