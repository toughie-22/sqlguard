package security_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/toughie-22/sqlguard/internal/generator"
	"github.com/toughie-22/sqlguard/pkg/models"
)

func TestGeneratedGoCodeIsSecure(t *testing.T) {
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
	if err := generator.GenerateGoCode(project, dir); err != nil {
		t.Fatalf("GenerateGoCode error: %v", err)
	}

	b, err := os.ReadFile(filepath.Join(dir, "db", "users.go"))
	if err != nil {
		t.Fatalf("reading generated code: %v", err)
	}
	code := string(b)

	if strings.Contains(code, "SELECT *") {
		t.Fatalf("generated code must not contain SELECT *")
	}
	if strings.Contains(code, "fmt.Sprintf") {
		t.Fatalf("generated code must not contain fmt.Sprintf")
	}
}

