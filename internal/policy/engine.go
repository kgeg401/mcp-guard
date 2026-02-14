package policy

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/kgeg401/mcp-guard/internal/config"
)

type Input struct {
	Tool        string
	Arguments   any
	PayloadSize int
}

type Decision struct {
	Allowed bool
	Reason  string
}

type compiledRule struct {
	raw   config.ArgRule
	regex *regexp.Regexp
}

type Engine struct {
	allowTools      map[string]struct{}
	denyTools       map[string]struct{}
	argRules        []compiledRule
	maxPayloadBytes int
	denyUnknown     bool
}

func NewEngine(policies config.Policies, defaults config.Defaults) (*Engine, error) {
	argRules := make([]compiledRule, 0, len(policies.ArgRules))
	for i, rule := range policies.ArgRules {
		op := strings.ToLower(strings.TrimSpace(rule.Op))
		compiled := compiledRule{raw: rule}
		if op == "regex" {
			pattern, ok := rule.Value.(string)
			if !ok {
				return nil, fmt.Errorf("arg_rules[%d]: regex op requires string value", i)
			}
			expr, err := regexp.Compile(pattern)
			if err != nil {
				return nil, fmt.Errorf("arg_rules[%d]: invalid regex: %w", i, err)
			}
			compiled.regex = expr
		}
		argRules = append(argRules, compiled)
	}

	return &Engine{
		allowTools:      listToSet(policies.AllowTools),
		denyTools:       listToSet(policies.DenyTools),
		argRules:        argRules,
		maxPayloadBytes: policies.MaxPayloadBytes,
		denyUnknown:     defaults.DenyUnknownTools,
	}, nil
}

func (e *Engine) Evaluate(input Input) Decision {
	if input.PayloadSize > e.maxPayloadBytes {
		return Decision{Allowed: false, Reason: "payload_too_large"}
	}

	tool := strings.TrimSpace(input.Tool)
	if tool == "" {
		return Decision{Allowed: false, Reason: "missing_tool"}
	}

	if _, denied := e.denyTools[tool]; denied {
		return Decision{Allowed: false, Reason: "tool_denied"}
	}

	if len(e.allowTools) > 0 {
		if _, allowed := e.allowTools[tool]; !allowed && e.denyUnknown {
			return Decision{Allowed: false, Reason: "unknown_tool_not_allowed"}
		}
	}

	for idx, rule := range e.argRules {
		if rule.raw.Tool != tool {
			continue
		}

		matched, reason := evaluateRule(rule, input.Arguments)
		if !matched {
			return Decision{Allowed: false, Reason: fmt.Sprintf("arg_rule_violation:%d:%s", idx, reason)}
		}
	}

	return Decision{Allowed: true, Reason: "allowed"}
}

func listToSet(values []string) map[string]struct{} {
	out := make(map[string]struct{}, len(values))
	for _, value := range values {
		trimmed := strings.TrimSpace(value)
		if trimmed != "" {
			out[trimmed] = struct{}{}
		}
	}
	return out
}

func evaluateRule(rule compiledRule, args any) (bool, string) {
	actual, exists := lookupPath(args, rule.raw.Path)
	op := strings.ToLower(strings.TrimSpace(rule.raw.Op))

	switch op {
	case "exists":
		if !exists {
			return false, "path_missing"
		}
		return true, ""
	case "not_exists":
		if exists {
			return false, "path_present"
		}
		return true, ""
	}

	if !exists {
		return false, "path_missing"
	}

	switch op {
	case "eq":
		if !equalValue(actual, rule.raw.Value) {
			return false, "eq_failed"
		}
	case "neq":
		if equalValue(actual, rule.raw.Value) {
			return false, "neq_failed"
		}
	case "in":
		expectedList, ok := toSlice(rule.raw.Value)
		if !ok {
			return false, "in_requires_list"
		}
		if !contains(expectedList, actual) {
			return false, "in_failed"
		}
	case "not_in":
		expectedList, ok := toSlice(rule.raw.Value)
		if !ok {
			return false, "not_in_requires_list"
		}
		if contains(expectedList, actual) {
			return false, "not_in_failed"
		}
	case "regex":
		actualText, ok := actual.(string)
		if !ok {
			return false, "regex_requires_string"
		}
		if rule.regex == nil || !rule.regex.MatchString(actualText) {
			return false, "regex_failed"
		}
	default:
		return false, "unsupported_op"
	}

	return true, ""
}

func lookupPath(value any, path string) (any, bool) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return value, true
	}

	segments := strings.Split(trimmed, ".")
	current := value
	for _, segment := range segments {
		switch typed := current.(type) {
		case map[string]any:
			next, ok := typed[segment]
			if !ok {
				return nil, false
			}
			current = next
		case []any:
			idx, err := strconv.Atoi(segment)
			if err != nil || idx < 0 || idx >= len(typed) {
				return nil, false
			}
			current = typed[idx]
		default:
			return nil, false
		}
	}

	return current, true
}

func equalValue(a, b any) bool {
	aJSON, errA := json.Marshal(a)
	bJSON, errB := json.Marshal(b)
	if errA != nil || errB != nil {
		return fmt.Sprint(a) == fmt.Sprint(b)
	}
	return string(aJSON) == string(bJSON)
}

func toSlice(v any) ([]any, bool) {
	typed, ok := v.([]any)
	if ok {
		return typed, true
	}

	switch in := v.(type) {
	case []string:
		out := make([]any, len(in))
		for i := range in {
			out[i] = in[i]
		}
		return out, true
	default:
		return nil, false
	}
}

func contains(values []any, target any) bool {
	for _, value := range values {
		if equalValue(value, target) {
			return true
		}
	}
	return false
}
