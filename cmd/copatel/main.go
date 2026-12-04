// Package main provides the copatel binary entrypoint for go install.
package main

import (
	"fmt"
	"os"

	"github.com/ProximaCA/artex-copatelonline/internal/cli"
)

var version = "v1.0.0"

func main() {
	if err := cli.Run(os.Args[1:], version, os.Stdout, os.Stderr); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "copatel: %v\n", err)
		os.Exit(1)
	}
}
