package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/kgeg401/mcp-guard/internal/config"
	"github.com/kgeg401/mcp-guard/internal/jsonrpc"
	"github.com/kgeg401/mcp-guard/internal/policy"
	"github.com/spf13/cobra"
)

type policyFixture struct {
	Name                 string          `json:"name"`
	Request              json.RawMessage `json:"request"`
	ExpectDecision       string          `json:"expect_decision"`
	ExpectReasonContains string          `json:"expect_reason_contains"`
}

func newPolicyCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "policy",
		Short: "Policy-related commands",
	}
	cmd.AddCommand(newPolicyTestCmd())
	return cmd
}

func newPolicyTestCmd() *cobra.Command {
	var fixturePatterns []string

	cmd := &cobra.Command{
		Use:   "test",
		Short: "Run policy fixtures",
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(fixturePatterns) == 0 {
				return errors.New("at least one --fixture pattern is required")
			}

			cfg, err := config.Load(configPath)
			if err != nil {
				return err
			}

			engine, err := policy.NewEngine(cfg.Policies, cfg.Defaults)
			if err != nil {
				return err
			}

			files, err := collectFixtures(fixturePatterns)
			if err != nil {
				return err
			}

			if len(files) == 0 {
				return errors.New("no fixture files matched")
			}

			failures := 0
			for _, file := range files {
				if err := runFixtureFile(engine, file); err != nil {
					failures++
					fmt.Fprintf(os.Stderr, "FAIL %s: %v\n", file, err)
				} else {
					fmt.Printf("PASS %s\n", file)
				}
			}

			if failures > 0 {
				return fmt.Errorf("%d fixture file(s) failed", failures)
			}
			return nil
		},
	}

	cmd.Flags().StringArrayVar(&fixturePatterns, "fixture", nil, "Fixture file path or glob (repeatable)")
	return cmd
}

func collectFixtures(patterns []string) ([]string, error) {
	fileSet := make(map[string]struct{})
	for _, pattern := range patterns {
		matches, err := filepath.Glob(pattern)
		if err != nil {
			return nil, fmt.Errorf("bad glob %q: %w", pattern, err)
		}
		if len(matches) == 0 {
			// treat direct path as valid if it exists
			if _, err := os.Stat(pattern); err == nil {
				matches = []string{pattern}
			}
		}
		for _, match := range matches {
			fileSet[match] = struct{}{}
		}
	}

	files := make([]string, 0, len(fileSet))
	for file := range fileSet {
		files = append(files, file)
	}
	return files, nil
}

func runFixtureFile(engine *policy.Engine, file string) error {
	data, err := os.ReadFile(file)
	if err != nil {
		return err
	}

	var fixture policyFixture
	if err := json.Unmarshal(data, &fixture); err != nil {
		return err
	}

	req, err := jsonrpc.ParseRequestPayload(fixture.Request)
	if err != nil {
		return err
	}

	tool, args := jsonrpc.ExtractToolAndArgs(req)
	decision := engine.Evaluate(policy.Input{
		Tool:        tool,
		Arguments:   args,
		PayloadSize: len(fixture.Request),
	})

	expected := strings.ToLower(strings.TrimSpace(fixture.ExpectDecision))
	switch expected {
	case "allow":
		if !decision.Allowed {
			return fmt.Errorf("expected allow, got deny (reason=%s)", decision.Reason)
		}
	case "deny":
		if decision.Allowed {
			return errors.New("expected deny, got allow")
		}
	default:
		return fmt.Errorf("unsupported expect_decision %q", fixture.ExpectDecision)
	}

	if fixture.ExpectReasonContains != "" && !strings.Contains(decision.Reason, fixture.ExpectReasonContains) {
		return fmt.Errorf("expected reason to contain %q, got %q", fixture.ExpectReasonContains, decision.Reason)
	}

	return nil
}
