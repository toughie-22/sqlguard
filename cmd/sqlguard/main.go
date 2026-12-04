package main

import (
	"fmt"
	"os"

	"github.com/toughie-22/sqlguard/internal/cli"
)

const version = "v0.1.0"

func main() {
	root := cli.NewRootCmd()
	root.Version = version
	root.SetVersionTemplate("sqlguard {{.Version}}\n")
	if err := root.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

