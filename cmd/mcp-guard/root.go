package main

import (
	"github.com/spf13/cobra"
)

var (
	configPath string
	rootCmd    = &cobra.Command{
		Use:   "mcp-guard",
		Short: "Secure MCP proxy with policy enforcement and audit logging",
	}
)

func init() {
	rootCmd.PersistentFlags().StringVar(&configPath, "config", "mcp-guard.yaml", "Path to config file")
	rootCmd.AddCommand(newRunCmd())
	rootCmd.AddCommand(newValidateCmd())
	rootCmd.AddCommand(newReplayCmd())
	rootCmd.AddCommand(newPolicyCmd())
}

func Execute() error {
	return rootCmd.Execute()
}
