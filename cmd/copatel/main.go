// Package main provides the copatel binary entrypoint for go install.
package main

import (
	"fmt"
	"os"

	"github.com/ProximaCA/artex-copatelonline/internal/cli"
	buildversion "github.com/ProximaCA/artex-copatelonline/internal/version"
)

var version = buildversion.Default

func main() {
	if err := cli.Run(os.Args[1:], buildversion.Resolve(version), os.Stdout, os.Stderr); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "copatel: %v\n", err)
		os.Exit(cli.ExitCodeOf(err))
	}
}
