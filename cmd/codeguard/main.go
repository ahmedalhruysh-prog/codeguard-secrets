package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/ahmedalhruysh-prog/codeguard-secrets/detectors"
	"github.com/ahmedalhruysh-prog/codeguard-secrets/scan"
)

const usage = "طريقة الاستخدام: codeguard scan [--explain] [FILE|-] | version | help"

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
	if len(args) == 0 || args[0] != "scan" {
		fmt.Fprintln(diag, usage)
		return 2
	}
	args = args[1:]
	explain := len(args) > 0 && args[0] == "--explain"
	if explain {
		args = args[1:]
	}
	if len(args) > 1 {
		fmt.Fprintln(diag, usage)
		return 2
	}
	if len(args) == 1 && args[0] != "-" {
		f, err := os.Open(args[0])
		if err != nil {
			fmt.Fprintln(diag, "تعذّر فتح المدخلات")
			return 2
		}
		defer f.Close()
		in = f
	}
	report, err := engine.Scan(in)
	if err != nil {
		fmt.Fprintln(diag, "تعذّر الفحص بسبب خطأ في القراءة أو تجاوز حدود الفحص")
		return 2
	}
	if json.NewEncoder(out).Encode(report) != nil {
		fmt.Fprintln(diag, "تعذّرت كتابة التقرير")
		return 2
	}
	if explain {
		if err := explainArabic(diag, report); err != nil {
			return 2
		}
	}
	if len(report.Findings) > 0 {
		return 1
	}
	return 0
}
