package main

import (
	"os"

	"github.com/Malhash2/Syptic/internal/cli"
)

// Runs the CLI with process stdin, stdout, and stderr and exits with its status.
func main() {
	app := cli.New(os.Stdin, os.Stdout, os.Stderr)
	os.Exit(app.Run(os.Args[1:]))
}
