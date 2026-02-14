package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"github.com/kgeg401/mcp-guard/internal/replay"
	"github.com/spf13/cobra"
)

func newReplayCmd() *cobra.Command {
	var logPath string
	var eventID string

	cmd := &cobra.Command{
		Use:   "replay",
		Short: "Replay one audit event by ID from a JSONL log",
		RunE: func(cmd *cobra.Command, args []string) error {
			if logPath == "" || eventID == "" {
				return errors.New("both --log and --id are required")
			}

			event, err := replay.FindEventInJSONL(logPath, eventID)
			if err != nil {
				return err
			}

			pretty, err := json.MarshalIndent(event, "", "  ")
			if err != nil {
				return fmt.Errorf("marshal event: %w", err)
			}
			_, _ = os.Stdout.Write(pretty)
			_, _ = os.Stdout.WriteString("\n")
			return nil
		},
	}

	cmd.Flags().StringVar(&logPath, "log", "", "Path to JSONL audit log")
	cmd.Flags().StringVar(&eventID, "id", "", "Event ID to replay")
	return cmd
}
