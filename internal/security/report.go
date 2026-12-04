package security

import (
	"fmt"
	"io"
)

func PrintReport(w io.Writer, issues []Issue) {
	for _, is := range issues {
		fmt.Fprintf(w, "[ %s ] %s:%d - %s\n", is.Severity, is.File, is.Line, is.Message)
		fmt.Fprintf(w, "  Suggestion: %s\n\n", is.Suggestion)
	}
}

func HasHigh(issues []Issue) bool {
	for _, is := range issues {
		if is.Severity == SeverityHigh {
			return true
		}
	}
	return false
}
