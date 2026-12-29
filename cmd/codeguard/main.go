package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"runtime/debug"
	"strconv"
	"strings"
	"unicode"

	"github.com/ahmedalhruysh-prog/codeguard-secrets/discovery"
	"github.com/ahmedalhruysh-prog/codeguard-secrets/reporting"
	"github.com/ahmedalhruysh-prog/codeguard-secrets/scan"
)

const usage = "ميزانية Go الاختيارية قبل الأمر --memory-mib=N\nحدود الفحص الاختيارية --timeout DURATION --decode-bytes N\n" + reportingUsage + "\n" + "طريقة الاستخدام: codeguard scan [--explain] [--include-path] [--workers N] [--max-file-size SIZE] [--max-files N] [--max-depth N] [--max-total-size SIZE] [--include GLOB] [--exclude GLOB] [--gitignore] [--no-codeguardignore] [--max-findings N] [FILE|DIR|-] | version | help\n" + historyUsage + "\n" + baselineUsage

func main() {
	debug.SetTraceback("none")
	disableCore()
	args := os.Args[1:]
	// هذا هدف مرن لعملية Go فقط. لا نرفع حداً أدنى فرضه المشغّل مسبقاً.
	if len(args) > 0 && strings.HasPrefix(args[0], "--memory-mib=") {
		mib, err := strconv.ParseUint(strings.TrimPrefix(args[0], "--memory-mib="), 10, 32)
		if err != nil || mib < 16 {
			fmt.Fprintln(os.Stderr, "ميزانية الذاكرة غير صالحة")
			os.Exit(2)
		}
		debug.SetMemoryLimit(min(int64(mib)<<20, debug.SetMemoryLimit(-1)))
		args = args[1:]
	}
	os.Exit(run(args, os.Stdin, os.Stdout, os.Stderr, nil))
}

func run(args []string, in io.Reader, out, diag io.Writer, engine scan.Engine) int {
	if len(args) > 0 && (args[0] == "config" || args[0] == "report" || args[0] == "policy") {
		return reports(args, out, diag)
	}
	if len(args) == 1 {
		switch args[0] {
		case "help", "--help", "-h":
			fmt.Fprintln(out, usage)
			return 0
		case "version", "--version":
			fmt.Fprintln(out, "codeguard "+reporting.Version)
			return 0
		}
	}
	if len(args) > 0 && args[0] == "baseline" {
		if len(args) > 1 && (args[1] == "scan" || args[1] == "compare") {
			for _, arg := range args[2:] {
				name, _, _ := strings.Cut(arg, "=")
				if name == "--format" || name == "--policy" || name == "--config" {
					return reports(args, out, diag)
				}
			}
		}
		return baseline(args[1:], out, diag)
	}
	if len(args) > 0 && args[0] == "git" {
		return history(args[1:], out, diag, engine)
	}
	if len(args) == 0 || args[0] != "scan" {
		fmt.Fprintln(diag, usage)
		return 2
	}
	args = args[1:]
	o := discovery.Defaults()
	flags := flag.NewFlagSet("scan", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	b := bindBudget(flags)
	explain := flags.Bool("explain", false, "")
	flags.BoolVar(&o.IncludePath, "include-path", false, "")
	flags.BoolVar(&o.NoCodeguardIgnore, "no-codeguardignore", false, "")
	flags.IntVar(&o.MaxFindings, "max-findings", o.MaxFindings, "")
	flags.BoolVar(&o.GitIgnore, "gitignore", false, "")
	flags.IntVar(&o.Workers, "workers", o.Workers, "")
	flags.IntVar(&o.MaxFiles, "max-files", o.MaxFiles, "")
	flags.IntVar(&o.MaxDepth, "max-depth", o.MaxDepth, "")
	flags.Func("max-file-size", "", sizeFlag(&o.MaxFile))
	flags.Func("max-total-size", "", sizeFlag(&o.MaxTotal))
	flags.Func("include", "", func(p string) error { o.Include = append(o.Include, p); return nil })
	flags.Func("exclude", "", func(p string) error { o.Exclude = append(o.Exclude, p); return nil })
	if flags.Parse(args) != nil || flags.NArg() > 1 || !o.Valid() || !b.valid() {
		fmt.Fprintln(diag, usage)
		return 2
	}
	ctx, stop := b.start()
	defer stop()
	engine = b.engine(engine)
	var limit int64
	flags.Visit(func(option *flag.Flag) {
		switch option.Name {
		case "max-file-size":
			limit = o.MaxFile
		case "max-total-size":
			if limit == 0 || o.MaxTotal < limit {
				limit = o.MaxTotal
			}
		}
	})

	var path string
	var verify, stable func() bool
	if flags.NArg() == 1 && flags.Arg(0) != "-" {
		name := strings.TrimSuffix(flags.Arg(0), "/")
		if name != "." {
			name = strings.TrimPrefix(name, "./")
		}
		if !fs.ValidPath(name) || len(name) > 4096 || strings.ContainsAny(name, "\\:") || strings.IndexFunc(name, unicode.IsControl) >= 0 {
			fmt.Fprintln(diag, "مسار غير مسموح")
			return 2
		}
		f, err := discovery.Open(name)
		if err != nil {
			fmt.Fprintln(diag, "تعذّر فتح المدخلات")
			return 2
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil {
			fmt.Fprintln(diag, "تعذّر فحص النوع")
			return 2
		}
		if info.IsDir() {
			return scanDirectory(ctx, f, name, info, engine, o, *explain, out, diag)
		}
		if limit > 0 && info.Size() > limit {
			fmt.Fprintln(diag, "تجاوز الملف الحد المسموح")
			return 2
		}
		if o.IncludePath && scan.SafePath(name) {
			path = name
		}
		input := &io.LimitedReader{R: f, N: info.Size()}
		in = input
		verify = func() bool { return input.N == 0 }
		stable = func() bool { return discovery.Unchanged(f, info) && sameTarget(name, info) }
	}
	if limit == 0 || verify != nil {
		limit = -1
	}
	if f, ok := in.(*os.File); ok && f == os.Stdin {
		pipe, err := interruptible(f)
		if err != nil {
			fmt.Fprintln(diag, "تعذر تهيئة التدفق")
			return 2
		}
		if pipe != f {
			defer pipe.Close()
		}
		in = pipe
		unregister := context.AfterFunc(ctx, func() { _ = pipe.Close() })
		defer unregister()
	}
	guard := &guardedReader{ctx: ctx, src: in, left: limit}
	report, err := collectStream(guard, path, engine, o.MaxFindings)
	// لا ننشر نتائج ملف تبدلت هويته، حتى لو انقضت المهلة أيضاً.
	if stable != nil && !stable() {
		fmt.Fprintln(diag, "تغيّر الملف أثناء القراءة")
		return 2
	}
	version, reason := "partial-1", ""
	switch {
	case streamError(ctx) != nil:
		reason = "cancelled"
	case errors.Is(err, scan.ErrLimit):
		reason = "findings"
	case guard.exhausted:
		reason = "bytes"
	case err != nil && len(report.Findings) > 0:
		version, reason = "partial-2", "read"
	case err != nil || verify != nil && !verify():
		fmt.Fprintln(diag, "تعذّرت قراءة المدخلات")
		return 2
	}
	if reason != "" {
		if len(report.Findings) > 0 {
			partial := struct {
				Version  string         `json:"version"`
				Complete bool           `json:"complete"`
				Reason   string         `json:"reason"`
				Findings []scan.Finding `json:"findings"`
			}{version, false, reason, report.Findings}
			if json.NewEncoder(out).Encode(partial) != nil {
				fmt.Fprintln(diag, "تعذّرت كتابة التقرير الجزئي")
			}
		}
		fmt.Fprintln(diag, "الفحص غير مكتمل بسبب الإلغاء أو حدود الفحص أو تعذر القراءة")
		return 2
	}
	if json.NewEncoder(out).Encode(report) != nil {
		fmt.Fprintln(diag, "تعذّرت كتابة التقرير")
		return 2
	}
	if report.Limits != 0 {
		warnCoverage(diag, report.Limits)
		return 2
	}
	if *explain {
		if err := explainArabic(diag, report); err != nil {
			return 2
		}
	}
	if len(report.Findings) > 0 {
		return 1
	}
	return 0
}

func sizeFlag(target *int64) func(string) error {
	return func(value string) error {
		value = strings.ToUpper(value)
		unit := int64(1)
		for _, suffix := range []string{"KB", "MB", "GB", "B"} {
			if strings.HasSuffix(value, suffix) {
				value = strings.TrimSuffix(value, suffix)
				unit = map[string]int64{"KB": 1000, "MB": 1000000, "GB": 1000000000, "B": 1}[suffix]
				break
			}
		}
		n, err := strconv.ParseInt(value, 10, 64)
		if err != nil || n < 1 || n > (1<<63-1)/unit {
			return os.ErrInvalid
		}
		*target = n * unit
		return nil
	}
}

// قد يتبدل الدليل الأب دون أي تغيّر في بيانات الواصف المثبت.
func sameTarget(name string, original os.FileInfo) bool {
	current, err := discovery.Open(name)
	if err != nil {
		return false
	}
	defer current.Close()
	info, err := current.Stat()
	return err == nil && os.SameFile(original, info)
}

func scanDirectory(ctx context.Context, f *os.File, name string, original os.FileInfo, engine scan.Engine, o discovery.Options, explain bool, out, diag io.Writer) int {

	tree, err := discovery.Scan(ctx, f, engine, o)
	if err != nil || !sameTarget(name, original) || json.NewEncoder(out).Encode(tree) != nil {
		fmt.Fprintln(diag, "تعذّر إصدار تقرير المجلد")
		return 2
	}
	if explain {
		if _, err := fmt.Fprintf(diag, "فُحص %d من %d، واستُبعد %d، وعدد النتائج %d.\n", tree.Scanned, tree.Discovered, tree.Excluded, tree.Secrets); err != nil {
			return 2
		}
		for _, item := range tree.Findings {
			if _, err := fmt.Fprintf(diag, "الملف رقم %d، ", item.File); err != nil {
				return 2
			}
			if explainArabic(diag, scan.Report{Findings: []scan.Finding{item.Finding}}) != nil {
				return 2
			}
		}
	}
	if tree.Limits != 0 {
		warnCoverage(diag, tree.Limits)
	}
	if !tree.Complete {
		fmt.Fprintln(diag, "الفحص جزئي. راجع حقل الأخطاء.")
		return 2
	}
	if tree.Secrets > 0 {
		return 1
	}
	return 0
}

func warnCoverage(w io.Writer, limits scan.Limits) {
	if limits&scan.MatchLimit != 0 {
		fmt.Fprintln(w, "تغطية جزئية بسبب حد المطابقات أو المرشحات.")
	}
	if limits&scan.DecodeLimit != 0 {
		fmt.Fprintln(w, "تغطية جزئية بسبب حدود فك الترميز.")
	}
}

// نحتفظ بما اكتمل قبل الخطأ دون تغيير عقد ScanSource القديم.
func collectStream(in io.Reader, path string, engine scan.Engine, limit int) (scan.Report, error) {
	if live, ok := engine.(interface {
		ScanTo(io.Reader, string, func(scan.Finding) bool) error
	}); ok {
		return scan.CollectLimit(in, path, live.ScanTo, limit)
	}
	report, err := engine.ScanSource(in, path)
	if len(report.Findings) > limit {
		report.Findings = report.Findings[:limit]
		err = scan.ErrLimit
	}
	return report, err
}
