package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/ahmedalhruysh-prog/codeguard-secrets/gitscan"
	"github.com/ahmedalhruysh-prog/codeguard-secrets/scan"
)

const historyUsage = "codeguard git [--all | --branch NAME | --tag NAME | --range A..B] [--since YYYY-MM-DD] [--max-commits N] [--workers N] [--max-file-size SIZE] [--max-total-size SIZE] [--max-findings N] [--explain] [DIR]"

func history(args []string, out, diag io.Writer, engine scan.Engine) int {
	o := gitscan.Defaults()
	f := flag.NewFlagSet("git", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	bgt := bindBudget(f)
	f.BoolVar(&o.All, "all", false, "")
	f.StringVar(&o.Branch, "branch", "", "")
	f.StringVar(&o.Tag, "tag", "", "")
	f.StringVar(&o.Range, "range", "", "")
	f.StringVar(&o.Since, "since", "", "")
	f.IntVar(&o.MaxCommits, "max-commits", o.MaxCommits, "")
	f.IntVar(&o.MaxFindings, "max-findings", o.MaxFindings, "")
	f.IntVar(&o.Workers, "workers", o.Workers, "")
	f.Func("max-file-size", "", sizeFlag(&o.MaxFile))
	f.Func("max-total-size", "", sizeFlag(&o.MaxTotal))
	explain := f.Bool("explain", false, "")
	f.IntVar(&o.MaxObjects, "max-objects", o.MaxObjects, "")
	err := f.Parse(args)
	if err == flag.ErrHelp {
		fmt.Fprintln(out, historyUsage)
		return 0
	}
	f.Visit(func(v *flag.Flag) {
		switch v.Name {
		case "branch", "tag", "since", "range":
			if v.Value.String() == "" {
				err = os.ErrInvalid
			}
		}
	})
	if err != nil || !bgt.valid() || f.NArg() > 1 || o.MaxObjects < 1 || !o.Valid() {
		fmt.Fprintln(diag, historyUsage)
		return 2
	}
	root := "."
	if f.NArg() == 1 {
		root = f.Arg(0)
		if root == "" {
			return 2
		}
	}
	e, ok := bgt.engine(engine).(gitscan.Engine)
	if !ok {
		return 2
	}
	ctx, cancel := bgt.start()
	defer cancel()
	report := gitscan.Scan(ctx, root, e, o)
	if json.NewEncoder(out).Encode(report) != nil {
		return 2
	}
	if *explain {
		if _, err := fmt.Fprintf(diag, "عدد الالتزامات %d والكائنات %d والنتائج %d.\n", report.Commits, report.Objects, len(report.Findings)); err != nil {
			return 2
		}
		for _, h := range report.Findings {
			if _, err := fmt.Fprintf(diag, "الالتزام %s، الملف رقم %d، ", h.Commit, h.File); err != nil {
				return 2
			}
			if explainArabic(diag, scan.Report{Findings: []scan.Finding{h.Finding}}) != nil {
				return 2
			}
		}
	}
	if !report.Complete {
		fmt.Fprintln(diag, "فحص سجل Git غير مكتمل. راجع حقل الأخطاء.")
		return 2
	}
	if len(report.Findings) > 0 {
		return 1
	}
	return 0
}
