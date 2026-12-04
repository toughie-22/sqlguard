package analyzer

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/toughie-22/sqlguard/internal/security"
)

func TestScanFile_DetectsInjectionPatterns(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "main.go")
	content := "package main\n\nimport \"fmt\"\n\nfunc bad(id string) {\n\tq := fmt.Sprintf(\"SELECT * FROM users WHERE id = \" + id)\n\t_ = q\n}\n"
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatalf("write temp file: %v", err)
	}

	issues, err := ScanFile(path)
	if err != nil {
		t.Fatalf("ScanFile error: %v", err)
	}

	if len(issues) != 2 {
		t.Fatalf("expected 2 issues, got %d: %+v", len(issues), issues)
	}

	var hasHigh, hasMedium bool
	for _, is := range issues {
		if is.Severity == security.SeverityHigh {
			hasHigh = true
		}
		if is.Severity == security.SeverityMedium {
			hasMedium = true
		}
	}
	if !hasHigh || !hasMedium {
		t.Fatalf("expected HIGH and MEDIUM issues, got %+v", issues)
	}
}

