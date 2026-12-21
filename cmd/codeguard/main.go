package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/ahmedalhruysh-prog/codeguard-secrets/detectors"
	"github.com/ahmedalhruysh-prog/codeguard-secrets/scan"
)

const usage = "Usage: codeguard scan [FILE|-] | version | help"

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr, scan.Lines{detectors.Assignment{}}))
}

func run(args []string, in io.Reader, out, diag io.Writer, engine scan.Engine) int {
	if len(args) == 1 {
		switch args[0] {
		case "help", "--help", "-h":
			fmt.Fprintln(out, usage)
			return 0
		case "version", "--version":
			fmt.Fprintln(out, "codeguard 0.1.0")
			return 0
		}
	}
	if len(args) < 1 || len(args) > 2 || args[0] != "scan" {
		fmt.Fprintln(diag, usage)
		return 2
	}
	if len(args) == 2 && args[1] != "-" {
		f, err := os.Open(args[1])
		if err != nil {
			fmt.Fprintln(diag, "cannot open input")
			return 2
		}
		defer f.Close()
		in = f
	}
	report, err := engine.Scan(in)
	if err != nil {
		fmt.Fprintln(diag, "scan failed: read error or limit exceeded")
		return 2
	}
	if json.NewEncoder(out).Encode(report) != nil {
		fmt.Fprintln(diag, "report write failed")
		return 2
	}
	if len(report.Findings) > 0 {
		return 1
	}
	return 0
}
