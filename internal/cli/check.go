package cli

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"
	"github.com/toughie-22/sqlguard/internal/analyzer"
	"github.com/toughie-22/sqlguard/internal/security"
)

func newCheckCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "check",
		Short: "Scan Go code for SQL injection risks and insecure SQL patterns",
		RunE: func(cmd *cobra.Command, args []string) error {
			return runCheck()
		},
	}
}

func runCheck() error {
	cwd, err := os.Getwd()
	if err != nil {
		return err
	}

	issues, err := analyzer.ScanDir(cwd)
	if err != nil {
		return err
	}

	if len(issues) == 0 {
		fmt.Println("No issues found.")
		return nil
	}

	security.PrintReport(os.Stdout, issues)

	if security.HasHigh(issues) {
		os.Exit(1)
	}
	return nil
}

