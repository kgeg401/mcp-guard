package main

import (
	"fmt"

	"github.com/kgeg401/mcp-guard/internal/config"
	"github.com/spf13/cobra"
)

func newValidateCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "validate",
		Short: "Validate configuration",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := config.Load(configPath)
			if err != nil {
				return err
			}
			fmt.Printf("config valid (version=%d, servers=%d)\n", cfg.Version, len(cfg.Servers))
			return nil
		},
	}
}
