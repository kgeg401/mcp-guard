package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"syscall"

	"github.com/kgeg401/mcp-guard/internal/audit"
	"github.com/kgeg401/mcp-guard/internal/config"
	"github.com/kgeg401/mcp-guard/internal/policy"
	"github.com/kgeg401/mcp-guard/internal/proxy"
	"github.com/kgeg401/mcp-guard/internal/ratelimit"
	"github.com/kgeg401/mcp-guard/internal/redact"
	"github.com/spf13/cobra"
)

func newRunCmd() *cobra.Command {
	var serverName string

	cmd := &cobra.Command{
		Use:   "run",
		Short: "Run MCP guard proxy",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := config.Load(configPath)
			if err != nil {
				return err
			}

			selected, serverCfg, err := cfg.SelectServer(serverName)
			if err != nil {
				return err
			}

			redactor, err := redact.New(cfg.Redaction)
			if err != nil {
				return fmt.Errorf("create redactor: %w", err)
			}

			engine, err := policy.NewEngine(cfg.Policies, cfg.Defaults)
			if err != nil {
				return fmt.Errorf("create policy engine: %w", err)
			}

			limiter, err := ratelimit.NewManager(cfg.RateLimits)
			if err != nil {
				return fmt.Errorf("create rate limiter: %w", err)
			}

			sink, err := audit.NewSink(cfg.Audit)
			if err != nil {
				return fmt.Errorf("create audit sink: %w", err)
			}
			defer sink.Close()

			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()

			upstream := exec.CommandContext(ctx, serverCfg.Command, serverCfg.Args...)
			upstream.Stderr = os.Stderr
			upstream.Env = append(os.Environ(), config.FormatEnv(serverCfg.Env)...)

			stdin, err := upstream.StdinPipe()
			if err != nil {
				return fmt.Errorf("open upstream stdin: %w", err)
			}

			stdout, err := upstream.StdoutPipe()
			if err != nil {
				return fmt.Errorf("open upstream stdout: %w", err)
			}

			if err := upstream.Start(); err != nil {
				return fmt.Errorf("start upstream: %w", err)
			}

			sess := proxy.NewSession(proxy.Options{
				ServerName:            selected,
				ClientIDFallback:      serverCfg.ClientID,
				UpstreamTimeoutMS:     serverCfg.TimeoutMS,
				UpstreamContentLength: serverCfg.Framing != "newline",
				RequestExcerptBytes:   cfg.Defaults.RequestExcerptBytes,
				ResponseExcerptBytes:  cfg.Defaults.ResponseExcerptBytes,
				FailClosed:            cfg.Defaults.FailClosed,
				PolicyEngine:          engine,
				Redactor:              redactor,
				RateLimiter:           limiter,
				AuditSink:             sink,
			})

			runErr := sess.Run(ctx, os.Stdin, os.Stdout, stdin, stdout)
			if errors.Is(runErr, context.Canceled) {
				runErr = nil
			}

			_ = stdin.Close()
			waitErr := upstream.Wait()
			if runErr != nil {
				return runErr
			}
			if waitErr != nil && !errors.Is(waitErr, context.Canceled) {
				return fmt.Errorf("upstream exited: %w", waitErr)
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&serverName, "server", "", "Server name from config (defaults to defaults.server or first entry)")
	return cmd
}
