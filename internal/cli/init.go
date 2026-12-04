package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/AlecAivazis/survey/v2"
	"github.com/spf13/cobra"
	"github.com/toughie-22/sqlguard/pkg/models"
)

var tableNameRe = regexp.MustCompile(`^[a-z_][a-z0-9_]*$`)

func NewRootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:   "sqlguard",
		Short: "SQLGuard - secure SQL and Go code generator/scanner",
	}
	root.AddCommand(newInitCmd())
	root.AddCommand(newGenerateCmd())
	root.AddCommand(newCheckCmd())
	return root
}

func newInitCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "init",
		Short: "Interactively create a sqlguard.json project config",
		RunE: func(cmd *cobra.Command, args []string) error {
			return runInit()
		},
	}
}

func runInit() error {
	cwd, err := os.Getwd()
	if err != nil {
		return err
	}
	defaultName := filepath.Base(cwd)

	// Overwrite check
	if _, err := os.Stat("sqlguard.json"); err == nil {
		overwrite := false
		prompt := &survey.Confirm{Message: "sqlguard.json already exists. Overwrite?", Default: false}
		if err := survey.AskOne(prompt, &overwrite); err != nil {
			return err
		}
		if !overwrite {
			fmt.Fprintln(os.Stderr, "aborted")
			return fmt.Errorf("init aborted")
		}
	}

	var projectName string
	if err := survey.AskOne(&survey.Input{Message: "Project Name:", Default: defaultName}, &projectName, survey.WithValidator(survey.Required)); err != nil {
		return err
	}

	db := "postgres"
	if err := survey.AskOne(&survey.Select{Message: "Database:", Options: []string{"postgres", "mysql", "sqlite"}, Default: "postgres"}, &db); err != nil {
		return err
	}

	var tableCount int
	if err := survey.AskOne(&survey.Input{Message: "How many tables?", Default: "1"}, &tableCount); err != nil {
		return err
	}
	if tableCount < 1 {
		return fmt.Errorf("must have at least one table")
	}

	project := models.Project{
		Name:      projectName,
		DB:        db,
		CreatedAt: time.Now().UTC().Format(time.RFC3339),
	}

	for i := 0; i < tableCount; i++ {
		table, err := promptTable(i + 1)
		if err != nil {
			return err
		}
		project.Tables = append(project.Tables, table)
	}

	if err := project.Validate(); err != nil {
		return err
	}

	data, err := json.MarshalIndent(project, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile("sqlguard.json", data, 0644); err != nil {
		return err
	}

	fmt.Println("Project saved to sqlguard.json. Run `sqlguard generate` to generate secure code.")
	return nil
}

func promptTable(n int) (models.Table, error) {
	var name string
	for {
		prompt := &survey.Input{Message: fmt.Sprintf("Table %d name (snake_case):", n)}
		if err := survey.AskOne(prompt, &name, survey.WithValidator(survey.Required)); err != nil {
			return models.Table{}, err
		}
		name = strings.TrimSpace(strings.ToLower(name))
		if !tableNameRe.MatchString(name) {
			fmt.Fprintln(os.Stderr, "Invalid table name. Use lowercase snake_case (e.g. user_accounts).")
			continue
		}
		break
	}

	var colCount int
	if err := survey.AskOne(&survey.Input{Message: "How many columns?", Default: "3"}, &colCount); err != nil {
		return models.Table{}, err
	}
	if colCount < 1 {
		return models.Table{}, fmt.Errorf("table must have at least one column")
	}

	table := models.Table{Name: name}
	for i := 0; i < colCount; i++ {
		col, err := promptColumn(i + 1)
		if err != nil {
			return models.Table{}, err
		}
		table.Columns = append(table.Columns, col)
	}

	table.Columns = ensureTimestampColumns(table.Columns)
	return table, nil
}

func promptColumn(n int) (models.Column, error) {
	var name string
	if err := survey.AskOne(&survey.Input{Message: fmt.Sprintf("Column %d name:", n)}, &name, survey.WithValidator(survey.Required)); err != nil {
		return models.Column{}, err
	}
	name = strings.TrimSpace(strings.ToLower(name))

	typeOpt := "text"
	if err := survey.AskOne(&survey.Select{
		Message: "Type:",
		Options: []string{"uuid", "varchar", "text", "int", "bigint", "boolean", "timestamptz", "decimal"},
		Default: "text",
	}, &typeOpt); err != nil {
		return models.Column{}, err
	}

	isPrimary := false
	isUnique := false
	isNullable := false
	isSensitive := false
	if err := survey.AskOne(&survey.Confirm{Message: "Is Primary?", Default: false}, &isPrimary); err != nil {
		return models.Column{}, err
	}
	if err := survey.AskOne(&survey.Confirm{Message: "Is Unique?", Default: false}, &isUnique); err != nil {
		return models.Column{}, err
	}
	if err := survey.AskOne(&survey.Confirm{Message: "Is Nullable?", Default: false}, &isNullable); err != nil {
		return models.Column{}, err
	}
	if err := survey.AskOne(&survey.Confirm{Message: "Is Sensitive?", Default: false}, &isSensitive); err != nil {
		return models.Column{}, err
	}

	col := models.Column{
		Name:        name,
		Type:        typeOpt,
		IsPrimary:   isPrimary,
		IsUnique:    isUnique,
		IsNullable:  isNullable,
		IsSensitive: isSensitive,
	}
	if typeOpt == "varchar" {
		col.Length = 255
	}

	if name == "password" {
		col.Name = "password_hash"
		col.Type = "varchar"
		col.Length = 255
		col.IsSensitive = true
		fmt.Fprintln(os.Stderr, "Warning: Password columns are stored as password_hash. Use bcrypt. Never store plain text.")
	}

	return col, nil
}

func ensureTimestampColumns(cols []models.Column) []models.Column {
	hasCreated := false
	hasUpdated := false
	for _, c := range cols {
		if c.Name == "created_at" {
			hasCreated = true
		}
		if c.Name == "updated_at" {
			hasUpdated = true
		}
	}
	if !hasCreated {
		cols = append(cols, models.Column{Name: "created_at", Type: "timestamptz", IsNullable: false})
	}
	if !hasUpdated {
		cols = append(cols, models.Column{Name: "updated_at", Type: "timestamptz", IsNullable: false})
	}
	return cols
}

