package analyzer

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"

	"github.com/toughie-22/sqlguard/internal/security"
)

func ScanDir(root string) ([]security.Issue, error) {
	var issues []security.Issue
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			name := d.Name()
			if name == "vendor" || name == ".git" || name == "testdata" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		fileIssues, err := scanFile(path)
		if err != nil {
			return err
		}
		issues = append(issues, fileIssues...)
		return nil
	})
	return issues, err
}

func ScanFile(path string) ([]security.Issue, error) {
	return scanFile(path)
}

func scanFile(path string) ([]security.Issue, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var issues []security.Issue
	scanner := bufio.NewScanner(f)
	buf := make([]byte, 0, 1024*64)
	scanner.Buffer(buf, 1024*1024)

	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := scanner.Text()
		trimmed := strings.TrimSpace(line)
		lower := strings.ToLower(line)

		hasFmtSprintfSQL := strings.Contains(line, "fmt.Sprintf") && containsSQLKeyword(lower)
		if hasFmtSprintfSQL {
			issues = append(issues, security.Issue{
				Severity:   security.SeverityHigh,
				File:       filepath.ToSlash(path),
				Line:       lineNo,
				Message:    "Possible SQL injection via fmt.Sprintf",
				Suggestion: "Use db.QueryRowContext/ExecContext with parameterized placeholders ($1 or ?)",
			})
		}

		if hasSQLStringConcat(line) && !hasFmtSprintfSQL {
			issues = append(issues, security.Issue{
				Severity:   security.SeverityHigh,
				File:       filepath.ToSlash(path),
				Line:       lineNo,
				Message:    "Possible SQL injection via string concatenation",
				Suggestion: "Use parameterized query placeholders instead of concatenating values",
			})
		}

		if containsPasswordColumn(trimmed) {
			issues = append(issues, security.Issue{
				Severity:   security.SeverityHigh,
				File:       filepath.ToSlash(path),
				Line:       lineNo,
				Message:    "Column named `password` detected (should be `password_hash`)",
				Suggestion: "Store only password_hash (bcrypt) and never plain-text passwords",
			})
		}

		if strings.Contains(lower, "select *") {
			issues = append(issues, security.Issue{
				Severity:   security.SeverityMedium,
				File:       filepath.ToSlash(path),
				Line:       lineNo,
				Message:    "SELECT * detected",
				Suggestion: "List explicit columns to avoid data leaks and brittle queries",
			})
		}

		if strings.Contains(line, "db.Query(") && !strings.Contains(line, "QueryContext(") && !strings.Contains(line, "QueryRowContext(") {
			issues = append(issues, security.Issue{
				Severity:   security.SeverityMedium,
				File:       filepath.ToSlash(path),
				Line:       lineNo,
				Message:    "db.Query without Context detected",
				Suggestion: "Use QueryContext/QueryRowContext/ExecContext with context.Context",
			})
		}

		// LOW: SELECT listing a table without LIMIT (heuristic)
		if isSelectLine(lower) && !strings.Contains(lower, "limit") && !strings.Contains(lower, "where") {
			issues = append(issues, security.Issue{
				Severity:   security.SeverityLow,
				File:       filepath.ToSlash(path),
				Line:       lineNo,
				Message:    "SELECT query without LIMIT detected",
				Suggestion: "Add LIMIT/OFFSET to prevent full table dumps",
			})
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return issues, nil
}

func containsSQLKeyword(lower string) bool {
	keywords := []string{"select ", "insert ", "update ", "delete "}
	for _, k := range keywords {
		if strings.Contains(lower, k) {
			return true
		}
	}
	return false
}

func hasSQLStringConcat(line string) bool {
	lower := strings.ToLower(line)
	if !containsSQLKeyword(lower) {
		return false
	}
	if strings.Contains(line, "\" +") || strings.Contains(line, "+ \"") || strings.Contains(line, "' +") || strings.Contains(line, "+ '") {
		return true
	}
	return false
}

func containsPasswordColumn(trimmed string) bool {
	lower := strings.ToLower(trimmed)
	if strings.Contains(lower, "password_hash") {
		return false
	}
	patterns := []string{"\"password\"", "`password`", "'password'", "name:\"password\"", "password varchar", "password text"}
	for _, p := range patterns {
		if strings.Contains(lower, p) {
			return true
		}
	}
	if strings.Contains(lower, "password") && (strings.Contains(lower, "column") || strings.Contains(lower, "json:\"password\"")) {
		return true
	}
	return false
}

func isSelectLine(lower string) bool {
	return strings.Contains(lower, "select ") && strings.Contains(lower, " from ")
}
