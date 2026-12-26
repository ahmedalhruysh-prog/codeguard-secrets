package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"

	"github.com/ahmedalhruysh-prog/codeguard-secrets/findings"
)

const baselineUsage = "codeguard baseline init|scan|create|compare|show|validate --store DIR [--mode worktree|git|both] [--workers N] [--max-findings N] [--expected-mac HEX] [--allowlist] [--allow-rule-wide] [.]"

func baseline(args []string, out, diag io.Writer) int {
	if len(args) == 0 || args[0] == "--help" {
		fmt.Fprintln(out, baselineUsage)
		return 0
	}
	fail := func() int {
		fmt.Fprintln(diag, "تعذّر إتمام إدارة النتائج. تحقّق من الخيارات والمخزن وصلاحياته وتوافق النطاق.")
		return 2
	}
	f := flag.NewFlagSet("baseline", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	bgt := bindBudget(f)
	path := f.String("store", "", "")
	action := args[0]
	var o findings.Options
	if action == "validate" || action == "compare" || action == "show" {
		f.Func("expected-mac", "", func(v string) error {
			if len(v) != 64 || o.ExpectedMAC != "" {
				return flag.ErrHelp
			}
			o.ExpectedMAC = v
			return nil
		})
	}
	switch action {
	case "scan", "compare", "create":
		f.StringVar(&o.Mode, "mode", "worktree", "")
		f.IntVar(&o.MaxFindings, "max-findings", 10000, "")
		f.IntVar(&o.Workers, "workers", 4, "")
		if action != "create" {
			f.BoolVar(&o.Allowlist, "allowlist", false, "")
			f.BoolVar(&o.RuleWide, "allow-rule-wide", false, "")
		}
	case "show", "validate", "init":
	default:
		return fail()
	}
	ids := f.Int("max-identities", 10000, "")
	objects := f.Int("max-objects", 100000, "")
	if f.Parse(args[1:]) != nil || !bgt.valid() || *ids < 1 || *ids > 10000 || *objects < 1 || *objects > 100000 || *path == "" || f.NArg() > 1 || f.NArg() == 1 && f.Arg(0) != "." {
		return fail()
	}
	if action == "init" {
		if findings.Init(*path) != nil {
			return fail()
		}
		fmt.Fprintln(out, "أُنشئ مخزن محلي جديد.")
		return 0
	}
	store, err := findings.Open(*path)
	if err != nil {
		return fail()
	}
	defer store.Close()
	if action == "show" || action == "validate" {
		b, err := store.Load()
		if err != nil || !b.Matches(o.ExpectedMAC) {
			return fail()
		}
		if action == "show" {
			if json.NewEncoder(out).Encode(b) != nil {
				return fail()
			}
		} else {
			fmt.Fprintln(out, "خط الأساس سليم.")
		}
		return 0
	}
	o.MaxIdentities = *ids
	o.MaxObjects = *objects
	o.DecodeBytes = bgt.decode
	ctx, stop := bgt.start()
	defer stop()
	report, err := store.Run(ctx, action, o)
	if err != nil || json.NewEncoder(out).Encode(report) != nil {
		return fail()
	}
	if !report.Complete {
		fmt.Fprintln(diag, "الفحص جزئي. لا يمكن استنتاج الغياب أو إنشاء خط أساس.")
		return 2
	}
	if report.Active > 0 {
		return 1
	}
	return 0
}
