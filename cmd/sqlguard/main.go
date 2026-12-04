package main

import (
	"fmt"
	"os"

	"github.com/toughie-22/sqlguard/internal/cli"
)

func main() {
	root := cli.NewRootCmd()
	root.Version = "v1.0.0"
	root.SetVersionTemplate("sqlguard {{.Version}}\n")
	if err := root.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

