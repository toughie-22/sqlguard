package cli

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/spf13/cobra"
	"github.com/toughie-22/sqlguard/internal/generator"
	"github.com/toughie-22/sqlguard/pkg/models"
)

func newGenerateCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "generate",
		Short: "Generate secure SQL schema, Go code, migrations, roles, and security report",
		RunE: func(cmd *cobra.Command, args []string) error {
			return runGenerate()
		},
	}
}

func runGenerate() error {
	data, err := os.ReadFile("sqlguard.json")
	if err != nil {
		if os.IsNotExist(err) {
			fmt.Fprintln(os.Stderr, "No sqlguard.json found. Run `sqlguard init` first.")
			os.Exit(1)
		}
		return err
	}

	var project models.Project
	if err := json.Unmarshal(data, &project); err != nil {
		return fmt.Errorf("invalid sqlguard.json: %w", err)
	}
	if err := project.Validate(); err != nil {
		return fmt.Errorf("invalid project config: %w", err)
	}

	outDir, err := os.Getwd()
	if err != nil {
		return err
	}

	schema, err := generator.GenerateSchema(project, outDir)
	if err != nil {
		return err
	}
	if err := generator.GenerateGoCode(project, outDir); err != nil {
		return err
	}
	if err := generator.GenerateMigrations(project, schema, outDir); err != nil {
		return err
	}
	if err := generator.GenerateRoles(outDir); err != nil {
		return err
	}
	if err := generator.GenerateSecurityMD(project, outDir); err != nil {
		return err
	}

	fmt.Println("Generated schema.sql, db/*.go, migrations/, SECURITY.md, roles.sql")
	return nil
}

