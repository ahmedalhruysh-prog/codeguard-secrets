package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/ahmedalhruysh-prog/codeguard-secrets/config"
	"github.com/ahmedalhruysh-prog/codeguard-secrets/findings"
	"github.com/ahmedalhruysh-prog/codeguard-secrets/policy"
	"github.com/ahmedalhruysh-prog/codeguard-secrets/reporting"
)

const reportingUsage = "codeguard config init|validate|show | policy validate|evaluate | report generate [--store DIR] [--config] [--policy strict|balanced|permissive|custom] [--format json|sarif|csv|html|text] [--compare] [.]"

// نرفض تكرار الخيار ولو تغيّرت صيغة إسناده بدلاً من اعتماد آخر قيمة بصمت.
type onceFlag struct {
	flag.Value
	used bool
}

// تستدعي مكتبة flag الدالة String على الغلاف الصفري عند تنسيق الاستخدام حتى لو كان المخرج مهملاً.
func (v *onceFlag) String() string {
	if v == nil || v.Value == nil {
		return ""
	}
	return v.Value.String()
}

func (v *onceFlag) Set(s string) error {
	if v.used {
		return config.Invalid
	}
	v.used = true
	return v.Value.Set(s)
}
func (v *onceFlag) IsBoolFlag() bool {
	b, ok := v.Value.(interface{ IsBoolFlag() bool })
	return ok && b.IsBoolFlag()
}

func reports(args []string, out, diag io.Writer) int {
	fail := func() int {
		fmt.Fprintln(diag, "تعذر التحقق من خيارات التقرير أو المخزن أو إتمام العملية.")
		return 3
	}
	if len(args) < 2 {
		return fail()
	}
	action := strings.Join(args[:2], " ")
	c := config.Defaults()
	if action == "config init" && len(args) == 4 && args[2] == "--store" {
		st, e := findings.Open(args[3])
		if e != nil {
			return fail()
		}
		defer st.Close()
		data, e := json.MarshalIndent(c, "", "  ")
		if e != nil || st.InitConfig(data) != nil {
			return fail()
		}
		fmt.Fprintln(out, "أُنشئ قالب الإعدادات في المخزن الخارجي.")
		return 0
	}
	if action == "config init" && len(args) == 2 {
		if json.NewEncoder(out).Encode(c) != nil {
			return fail()
		}
		return 0
	}
	managed := action == "baseline scan" || action == "baseline compare"
	scan := managed || action == "report generate" || action == "policy evaluate"
	if !scan && action != "config validate" && action != "config show" && action != "policy validate" {
		return fail()
	}
	f := flag.NewFlagSet("report", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	bgt := bindBudget(f)
	path := f.String("store", "", "")
	load := f.Bool("config", false, "")
	approve := f.Bool("approve-policy", false, "")
	wide := f.Bool("allow-rule-wide", false, "")
	create := f.Bool("create-baseline", false, "")
	expected := f.String("expected-mac", "", "")
	var cli config.Settings
	f.StringVar(&cli.Mode, "mode", "", "")
	f.IntVar(&cli.Workers, "workers", 0, "")
	f.IntVar(&cli.MaxFiles, "max-files", 0, "")
	f.IntVar(&cli.MaxCommits, "max-commits", 0, "")
	f.IntVar(&cli.MaxFindings, "max-findings", 0, "")
	f.Int64Var(&cli.MaxFile, "max-file-bytes", 0, "")
	f.Int64Var(&cli.MaxTotal, "max-total-bytes", 0, "")
	f.StringVar(&cli.Profile, "policy", "", "")
	f.StringVar(&cli.MinSeverity, "min-severity", "", "")
	f.StringVar(&cli.MinConfidence, "min-confidence", "", "")
	f.IntVar(&cli.MaxNew, "max-new", 0, "")
	f.StringVar(&cli.Format, "format", "", "")
	f.BoolVar(&cli.SummaryOnly, "summary-only", false, "")
	f.BoolVar(&cli.Compare, "compare", false, "")
	f.BoolVar(&cli.Allowlist, "allowlist", false, "")
	disabled := f.String("disabled-rules", "", "")
	ids := f.Int("max-identities", 10000, "")
	objects := f.Int("max-objects", 100000, "")
	output := f.Int("max-output-bytes", reporting.MaxOutput, "")
	f.VisitAll(func(x *flag.Flag) { x.Value = &onceFlag{Value: x.Value} })
	if f.Parse(args[2:]) != nil || !bgt.valid() || *ids < 1 || *ids > 10000 || *objects < 1 || *objects > 100000 || f.NArg() > 1 || f.NArg() == 1 && (!scan || f.Arg(0) != ".") {
		return fail()
	}
	provided := map[string]bool{}
	f.Visit(func(x *flag.Flag) { provided[x.Name] = true })
	if provided["expected-mac"] && len(*expected) != 64 || provided["store"] && *path == "" {
		return fail()
	}
	var store *findings.Store
	var err error
	if *path != "" {
		store, err = findings.Open(*path)
		if err != nil {
			return fail()
		}
		defer store.Close()
	}
	if *load || action == "config validate" || (action == "config show" || action == "policy validate") && store != nil {
		if store == nil {
			return fail()
		}
		data, e := store.Config()
		if e != nil {
			return fail()
		}
		c, err = config.Parse(data)
		if err != nil {
			return fail()
		}
	}
	// لا يُطبّق إلا ما مرّره المستخدم، بما فيه القيم المنطقية السالبة.
	if provided["policy"] && c.Profile != cli.Profile {
		c.Settings = policy.Settings{Profile: cli.Profile}
	}
	f.Visit(func(x *flag.Flag) {
		switch x.Name {
		case "workers":
			c.Workers = cli.Workers
		case "mode":
			c.Mode = cli.Mode
		case "max-files":
			c.MaxFiles = cli.MaxFiles
		case "max-commits":
			c.MaxCommits = cli.MaxCommits
		case "max-findings":
			c.MaxFindings = cli.MaxFindings
		case "max-file-bytes":
			c.MaxFile = cli.MaxFile
		case "max-total-bytes":
			c.MaxTotal = cli.MaxTotal
		case "format":
			c.Format = cli.Format
		case "summary-only":
			c.SummaryOnly = cli.SummaryOnly
		case "allowlist":
			c.Allowlist = cli.Allowlist
		case "compare":
			c.Compare = cli.Compare
		case "min-confidence":
			c.MinConfidence = cli.MinConfidence
		case "min-severity":
			c.MinSeverity = cli.MinSeverity
		case "max-new":
			c.MaxNew = cli.MaxNew
		case "disabled-rules":
			c.Disabled = []string{}
			if *disabled != "" {
				c.Disabled = strings.Split(*disabled, ",")
				slices.Sort(c.Disabled)
			}
		}
	})
	if managed {
		if store == nil || *create || provided["compare"] {
			return fail()
		}
		c.Compare = action == "baseline compare"
	}
	if *output < 1 || *output > reporting.MaxOutput || !c.Valid() || *wide && !c.Allowlist || *expected != "" && !c.Compare {
		return fail()
	}
	if *create && (!scan || c.Compare || c.Allowlist || store == nil || c.SummaryOnly) {
		return fail()
	}
	if !scan {
		if action == "config show" {
			if json.NewEncoder(out).Encode(c) != nil {
				return fail()
			}
		} else {
			fmt.Fprintln(out, "الإعدادات والسياسة صالحتان.")
		}
		return 0
	}
	if (c.Compare || c.Allowlist) && store == nil {
		return fail()
	}
	if (len(c.Disabled) > 0 || *load && (c.Mode != "worktree" || c.Profile != "strict" || c.Allowlist || c.Compare || c.SummaryOnly)) && !*approve {
		fmt.Fprintln(diag, "راجع الإعدادات أولاً ثم استخدم --approve-policy لاعتماد التخفيض أو الاستثناء.")
		return 3
	}
	o := findings.Options{Mode: c.Mode, Workers: c.Workers, MaxFindings: c.MaxFindings, Limits: &c.Limits, Allowlist: c.Allowlist, RuleWide: *wide, ExpectedMAC: *expected}
	o.MaxIdentities = *ids
	o.MaxObjects = *objects
	o.DecodeBytes = bgt.decode
	ctx, stop := bgt.start()
	defer stop()
	start := time.Now()
	var r findings.Report
	if store == nil {
		r, err = findings.Transient(ctx, o)
	} else {
		op := "scan"
		if *create {
			op = "create"
		}
		if c.Compare {
			op = "compare"
		}
		r, err = store.Run(ctx, op, o)
	}
	if err != nil {
		return fail()
	}
	code, e := reporting.WriteLimit(out, r, c, time.Since(start), *output)
	if e != nil {
		return fail()
	}
	return code
}
