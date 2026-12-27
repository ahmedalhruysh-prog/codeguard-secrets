package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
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
	if err != nil || writeManaged(out, report) != nil {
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

// نحدّ ذاكرة الترميز بمقطع من المواضع حتى لو تكررت هوية واحدة آلاف المرات.
// يتحقق الاختبار من تطابق البايتات مع الترميز السابق.
func writeManaged(out io.Writer, r findings.Report) error {
	groups := r.Groups
	if len(groups) == 0 {
		return json.NewEncoder(out).Encode(r)
	}
	r.Groups = nil
	header, err := json.Marshal(r)
	if err != nil {
		return err
	}
	prefix, ok := bytes.CutSuffix(header, []byte(`"groups":null}`))
	if !ok {
		return errors.New("بنية التقرير غير متوافقة")
	}
	w := bufio.NewWriterSize(out, 32768)
	// نستعمل مخزناً محلياً واحداً لبيانات التقرير المحجوبة فقط.
	var scratch bytes.Buffer
	encoder := json.NewEncoder(&scratch)
	encode := func(v any) ([]byte, error) {
		scratch.Reset()
		if err := encoder.Encode(v); err != nil {
			return nil, err
		}
		return bytes.TrimSuffix(scratch.Bytes(), []byte{'\n'}), nil
	}
	w.Write(prefix)
	w.WriteString(`"groups":[`)
	for i, g := range groups {
		if i > 0 {
			w.WriteByte(',')
		}
		if len(g.Locations) <= 64 {
			b, e := encode(g)
			if e != nil {
				return e
			}
			if _, e = w.Write(b); e != nil {
				return e
			}
			continue
		}
		locations := g.Locations
		g.Locations = nil
		b, e := encode(g)
		if e != nil {
			return e
		}
		h, ok := bytes.CutSuffix(b, []byte(`"locations":null}`))
		if !ok {
			return errors.New("بنية المواضع غير متوافقة")
		}
		w.Write(h)
		w.WriteString(`"locations":[`)
		for offset := 0; offset < len(locations); offset += 64 {
			if offset != 0 {
				w.WriteByte(',')
			}
			chunk, e := encode(locations[offset:min(offset+64, len(locations))])
			if e != nil {
				return e
			}
			if _, e = w.Write(chunk[1 : len(chunk)-1]); e != nil {
				return e
			}
		}
		w.WriteString("]}")
	}
	w.WriteString("]}\n")
	return w.Flush()
}
