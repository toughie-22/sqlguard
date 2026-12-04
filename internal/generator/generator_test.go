package generator

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/toughie-22/sqlguard/pkg/models"
)

func TestGenerateSchema_UsersTable(t *testing.T) {
	project := models.Project{
		Name: "testproj",
		DB:   "postgres",
		Tables: []models.Table{
			{
				Name: "users",
				Columns: []models.Column{
					{Name: "id", Type: "uuid", IsPrimary: true},
					{Name: "email", Type: "varchar", Length: 255, IsUnique: true},
					{Name: "password_hash", Type: "varchar", Length: 255, IsSensitive: true},
					{Name: "created_at", Type: "timestamptz"},
					{Name: "updated_at", Type: "timestamptz"},
				},
			},
		},
	}

	dir := t.TempDir()
	schema, err := GenerateSchema(project, dir)
	if err != nil {
		t.Fatalf("GenerateSchema error: %v", err)
	}

	if !strings.Contains(schema, "gen_random_uuid()") {
		t.Fatalf("expected schema to contain gen_random_uuid(), got:\n%s", schema)
	}
	if !strings.Contains(schema, "UNIQUE") {
		t.Fatalf("expected schema to contain UNIQUE, got:\n%s", schema)
	}
	if !strings.Contains(schema, "CREATE INDEX IF NOT EXISTS idx_users_email ON users(email);") {
		t.Fatalf("expected schema to contain email index, got:\n%s", schema)
	}

	// also ensure file was written
	b, err := os.ReadFile(filepath.Join(dir, "schema.sql"))
	if err != nil {
		t.Fatalf("reading schema.sql: %v", err)
	}
	if string(b) != schema {
		t.Fatalf("schema file content mismatch")
	}
}

