package generator

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/toughie-22/sqlguard/pkg/models"
)

func GenerateMigrations(project models.Project, schema string, outDir string) error {
	migrationsDir := filepath.Join(outDir, "migrations")
	if err := os.MkdirAll(migrationsDir, 0755); err != nil {
		return err
	}

	upPath := filepath.Join(migrationsDir, "000001_create_"+project.Name+".up.sql")
	if err := os.WriteFile(upPath, []byte(schema), 0644); err != nil {
		return err
	}

	var down strings.Builder
	// Reverse order for drops
	for i := len(project.Tables) - 1; i >= 0; i-- {
		down.WriteString(fmt.Sprintf("DROP TABLE IF EXISTS %s;\n", project.Tables[i].Name))
	}
	downPath := filepath.Join(migrationsDir, "000001_create_"+project.Name+".down.sql")
	if err := os.WriteFile(downPath, []byte(down.String()), 0644); err != nil {
		return err
	}
	return nil
}

func GenerateRoles(outDir string) error {
	content := `-- Least privilege roles
CREATE ROLE app_read NOLOGIN;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO app_read;
CREATE ROLE app_write NOLOGIN;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO app_write;
`
	return os.WriteFile(filepath.Join(outDir, "roles.sql"), []byte(content), 0644)
}

func GenerateSecurityMD(project models.Project, outDir string) error {
	var b strings.Builder
	b.WriteString("# SQLGuard Security Report\n\n")
	b.WriteString("Generated for project: " + project.Name + "\n\n")
	b.WriteString("## Findings & Suggestions\n\n")

	found := false
	for _, t := range project.Tables {
		for _, c := range t.Columns {
			if c.IsSensitive {
				found = true
				b.WriteString(fmt.Sprintf("- Table `%s` contains sensitive data (`%s`). Enable audit logging and restrict access to app_read role.\n", t.Name, c.Name))
			}
		}
		hasEmail := false
		hasEmailIndex := false
		hasUpdatedAt := false
		hasUserID := false
		for _, c := range t.Columns {
			if c.Name == "email" {
				hasEmail = true
				// index created by generator
				hasEmailIndex = true
			}
			if c.Name == "updated_at" {
				hasUpdatedAt = true
			}
			if c.Name == "user_id" && c.IsForeignKey {
				hasUserID = true
			}
		}
		if hasEmail && !hasEmailIndex {
			found = true
			b.WriteString(fmt.Sprintf("- Table `%s` has `email` but no index. Add an index on email.\n", t.Name))
		}
		if hasUserID {
			// generator adds FK indexes, but mention as confirmation
			_ = hasUserID
		}
		if !hasUpdatedAt {
			found = true
			b.WriteString(fmt.Sprintf("- Table `%s` has no `updated_at` column. Consider adding it for auditing.\n", t.Name))
		}
	}

	sensitiveNames := map[string]bool{"payments": true, "orders": true, "transactions": true}
	for name := range sensitiveNames {
		has := false
		hasAudit := false
		for _, t := range project.Tables {
			if t.Name == name {
				has = true
			}
			if t.Name == name+"_audit" {
				hasAudit = true
			}
		}
		if has && !hasAudit {
			found = true
			b.WriteString(fmt.Sprintf("- Consider adding an audit table for `%s` (%s_audit).\n", name, name))
		}
	}

	// FK index suggestions (generator creates them, but report should mention)
	for _, t := range project.Tables {
		for _, c := range t.Columns {
			if c.IsForeignKey {
				b.WriteString(fmt.Sprintf("- Table `%s` has foreign key `%s`. Index is generated (`idx_%s_%s`).\n", t.Name, c.Name, t.Name, c.Name))
				found = true
			}
		}
	}

	if !found {
		b.WriteString("- No major issues detected. Review manually for your threat model.\n")
	}

	b.WriteString("\n## Developer Checklist\n\n")
	b.WriteString("- [ ] Use bcrypt for password hashing\n")
	b.WriteString("- [ ] Use TLS for database connections\n")
	b.WriteString("- [ ] Rotate DB credentials regularly\n")
	b.WriteString("- [ ] Use app_read for SELECT-only queries\n")
	b.WriteString("- [ ] Use parameterized queries only (never string concatenation)\n")
	b.WriteString("- [ ] Review generated code before production use\n")

	return os.WriteFile(filepath.Join(outDir, "SECURITY.md"), []byte(b.String()), 0644)
}

