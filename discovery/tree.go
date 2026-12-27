// تدير حزمة discovery اكتشاف الملفات وتوزيع واصفاتها على عدد محدود من العمال.
package discovery

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/ahmedalhruysh-prog/codeguard-secrets/scan"
)

type Options struct {
	// اختيارياً يربط التطبيق الموثوق رقم الملف بمساره في ذاكرته الخاصة فقط.
	OnFile                      func(int, string) `json:"-"`
	NoCodeguardIgnore           bool
	MaxFindings                 int
	Workers, MaxFiles, MaxDepth int
	MaxFile, MaxTotal           int64
	GitIgnore, IncludePath      bool
	Include, Exclude            []string
}

func Defaults() Options {
	return Options{MaxFindings: scan.MaxFindings, Workers: 4, MaxFiles: 10000, MaxDepth: 32, MaxFile: 10_000_000, MaxTotal: 1_000_000_000}
}

func (o Options) Valid() bool {
	if o.MaxFindings < 1 || o.MaxFindings > scan.MaxFindings || o.Workers < 1 || o.Workers > 32 || o.MaxFiles < 1 || o.MaxFiles > 100000 || o.MaxDepth < 0 || o.MaxDepth > 64 || o.MaxFile <= 0 || o.MaxTotal <= 0 || len(o.Include)+len(o.Exclude) > 128 {
		return false
	}
	for _, patterns := range [][]string{o.Include, o.Exclude} {
		for _, p := range patterns {
			if r, ok := parseRule("", p); !ok || r.negate {
				return false
			}
		}
	}
	return true
}

type Finding struct {
	scan.Finding
	File int `json:"file"`
}
type Report struct {
	Limits     scan.Limits    `json:"-"`
	Version    string         `json:"version"`
	Findings   []Finding      `json:"findings"`
	Discovered int            `json:"discovered"`
	Scanned    int            `json:"scanned"`
	Excluded   int            `json:"excluded"`
	Reasons    map[string]int `json:"reasons"`
	Errors     map[string]int `json:"errors"`
	Secrets    int            `json:"secrets"`
	Bytes      int64          `json:"bytes"`
	Read       int64          `json:"readBytes"`
	Duration   int64          `json:"durationMs"`
	Complete   bool           `json:"complete"`
}

type job struct {
	limits   scan.Limits
	file     *os.File
	info     os.FileInfo
	name     string
	index    int
	read     int64
	reason   string
	relative string
	results  chan scan.Finding
	stop     chan struct{}
}

type stream struct {
	ctx context.Context
	*io.LimitedReader
	binary bool
}

func (s *stream) RemainingBytes() int64 { return s.N }

func (s *stream) Read(p []byte) (int, error) {
	if err := s.ctx.Err(); err != nil {
		return 0, err
	}
	n, err := s.LimitedReader.Read(p)
	if bytes.IndexByte(p[:n], 0) >= 0 {
		s.binary = true
		return 0, os.ErrInvalid
	}
	return n, err
}

type streamingEngine interface {
	ScanTo(io.Reader, string, func(scan.Finding) bool) error
}

func (j *job) process(ctx context.Context, engine scan.Engine) {
	defer close(j.results)
	defer j.file.Close()
	input := stream{ctx: ctx, LimitedReader: &io.LimitedReader{R: j.file, N: j.info.Size()}}
	emit := func(f scan.Finding) bool {
		select {
		case <-j.stop:
			return false
		case <-ctx.Done():
			return false
		case j.results <- f:
			return true
		}
	}
	var err error
	if live, ok := engine.(streamingEngine); ok {
		err = live.ScanTo(&input, j.name, emit)
		if errors.As(err, &j.limits) {
			err = nil
		}
		if errors.Is(err, scan.ErrLimit) {
			// نكمل القراءة دون توليد نتائج إضافية لكشف البيانات الثنائية أو التغيّر المتأخر.
			_, err = io.Copy(io.Discard, &input)
		}
	} else {
		var report scan.Report
		report, err = engine.ScanSource(&input, j.name)
		j.limits = report.Limits
		if err == nil {
			for _, f := range report.Findings {
				if !emit(f) {
					break
				}
			}
		}
	}
	j.read = j.info.Size() - input.N
	switch {
	case ctx.Err() != nil:
		j.reason = "cancelled"
	case !Unchanged(j.file, j.info):
		j.reason = "changed"
	case input.binary:
		j.reason = "binary"
	case err != nil:
		j.reason = "scan"
	case input.N != 0:
		j.reason = "changed"
	}
}

type walker struct {
	Options
	Report
	ctx              context.Context
	mount            string
	remaining        int64
	entries          int
	jobs             chan *job
	batch            []*job
	include, exclude []rule
}

func (w *walker) fail(reason string) { w.Errors[reason]++; w.Complete = false }
func (w *walker) skip(reason string) {
	w.Excluded++
	w.Reasons[reason]++
	switch reason {
	case "binary", "ignored", "filtered", "special", "symlink", "git":
	default:
		w.fail(reason)
	}
}

// يسحب المنسق النتائج بالترتيب حتى لا يحجز كل عامل ميزانية تقرير كامل.
func (w *walker) flush(n int) {
	for _, j := range w.batch[:n] {
		start := len(w.Findings)
		overflow := false
		for f := range j.results {
			if len(w.Findings) == w.MaxFindings {
				if !overflow {
					close(j.stop)
					overflow = true
				}
				continue
			}
			// لا نحجز تقريراً كبيراً للملفات النظيفة. نحدّ من نسخ الشرائح عند كثافة النتائج.
			if len(w.Findings) == 256 && w.MaxFindings > 256 {
				w.Findings = slices.Grow(w.Findings, min(2048, w.MaxFindings)-256)
			}
			if len(w.Findings) == 2048 && w.MaxFindings > 2048 {
				w.Findings = slices.Grow(w.Findings, min(4096, w.MaxFindings)-2048)
			}
			w.Findings = append(w.Findings, Finding{f, j.index})
		}
		w.Read += j.read
		if j.reason != "" {
			clear(w.Findings[start:])
			w.Findings = w.Findings[:start]
			w.skip(j.reason)
			continue
		}
		if j.limits != 0 {
			w.Limits |= j.limits
			w.fail("scan")
		}
		if overflow {
			w.fail("findings")
		}
		if w.OnFile != nil && len(w.Findings) > start {
			w.OnFile(j.index, j.relative)
		}
		w.Scanned++
		w.Bytes += j.read
	}
	w.batch = slices.Delete(w.batch, 0, n)
}

func (w *walker) load(dir *os.File, base, name string, rules []rule) []rule {
	f, why := child(dir, name, w.mount)
	if why == "missing" {
		return rules
	}
	if why != "" {
		w.fail("config")
		return rules
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > 65536 || info.Size() > w.remaining || info.Size() > w.MaxFile {
		w.fail("config")
		return rules
	}
	data, err := io.ReadAll(io.LimitReader(f, info.Size()))
	w.remaining -= int64(len(data))
	w.Read += int64(len(data))
	if !Unchanged(f, info) || err != nil || int64(len(data)) != info.Size() || bytes.IndexByte(data, 0) >= 0 {
		w.fail("config")
		return rules
	}
	original := rules
	for line := range strings.SplitSeq(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		r, ok := parseRule(base, line)
		if !ok || len(rules) >= 256 {
			w.fail("config")
			return original
		}
		rules = append(rules, r)
	}
	return rules
}

func (w *walker) walk(dir *os.File, base string, depth int, rules []rule) bool {
	if w.ctx.Err() != nil {
		return false
	}
	if w.GitIgnore {
		rules = w.load(dir, base, ".gitignore", rules)
	}
	if depth == 0 && !w.NoCodeguardIgnore {
		rules = w.load(dir, base, ".codeguardignore", rules)
	}
	// حد مستقل لعدد المدخلات يشمل المجلدات الفارغة ولا يتطلب تحميل شجرة كاملة.
	names, err := dir.Readdirnames(200001 - w.entries)
	if err != nil && err != io.EOF {
		w.fail("directory")
		return true
	}
	w.entries += len(names)
	if w.entries > 200000 {
		w.fail("entries")
		return false
	}
	slices.Sort(names)
	for _, part := range names {
		if w.ctx.Err() != nil {
			return false
		}
		name := part
		if base != "" {
			name = base + "/" + part
		}
		f, why := child(dir, part, w.mount)
		var info os.FileInfo
		if why == "" {
			info, err = f.Stat()
			if err != nil {
				f.Close()
				why = "access"
			}
		}
		isDir := why == "" && info.IsDir()
		if !isDir {
			if w.Discovered >= w.MaxFiles {
				if why == "" {
					f.Close()
				}
				w.fail("files")
				return false
			}
			w.Discovered++
			if why != "" {
				w.skip(why)
				continue
			}
		}
		reason := ""
		switch {
		case part == ".git":
			reason = "git"
		case ignored(rules, name, isDir):
			reason = "ignored"
		case isDir && depth >= w.MaxDepth:
			reason = "depth"
		}
		for _, r := range w.exclude {
			if r.matches(name, isDir) {
				reason = "filtered"
				break
			}
		}
		if isDir {
			if reason != "" {
				f.Close()
				if reason == "depth" {
					w.fail(reason)
				}
				continue
			}
			ok := w.walk(f, name, depth+1, rules)
			f.Close()
			if !ok {
				return false
			}
			continue
		}
		if reason == "" && len(w.Include) > 0 {
			reason = "filtered"
			for _, r := range w.include {
				if r.matches(name, false) {
					reason = ""
					break
				}
			}
		}
		if reason == "" {
			switch {
			case info.Size() < 0 || info.Size() > w.MaxFile:
				reason = "size"
			case info.Size() > w.remaining:
				reason = "total"
			}
		}
		if reason != "" {
			f.Close()
			w.skip(reason)
			continue
		}
		w.remaining -= info.Size()
		relative := name
		if !w.IncludePath || !scan.SafePath(name) {
			name = ""
		}
		j := &job{relative: relative, results: make(chan scan.Finding, 4), stop: make(chan struct{}), file: f, info: info, index: w.Discovered, name: name}
		w.batch = append(w.batch, j)

		w.jobs <- j
		// نصف النافذة قيد التنفيذ ونصفها في الانتظار. نحرر أقدم مهمة فقط.
		if len(w.batch) == 2*w.Workers {
			w.flush(1)
		}
	}
	return true
}

// Scan يستعير واصف المجلد ويستهلك موضع القراءة فيه. يجب أن يكون المحرك آمناً للتوازي.
func Scan(ctx context.Context, root *os.File, engine scan.Engine, o Options) (Report, error) {
	start := time.Now()
	if !o.Valid() {
		return Report{}, errors.New("خيارات غير صالحة")
	}
	info, err := root.Stat()
	if err != nil || !info.IsDir() {
		return Report{}, errors.New("دليل غير صالح")
	}
	id, err := mountID(root)
	if err != nil {
		return Report{}, errors.New("تعذّر التحقق من التركيب")
	}
	w := walker{Options: o, ctx: ctx, mount: id, remaining: o.MaxTotal, jobs: make(chan *job, o.Workers), batch: make([]*job, 0, 2*o.Workers),
		Report: Report{Version: "3", Complete: true, Findings: []Finding{}, Reasons: map[string]int{}, Errors: map[string]int{}}}
	for _, p := range o.Include {
		r, _ := parseRule("", p)
		w.include = append(w.include, r)
	}
	for _, p := range o.Exclude {
		r, _ := parseRule("", p)
		w.exclude = append(w.exclude, r)
	}
	var pool sync.WaitGroup
	for range o.Workers {
		pool.Go(func() {
			for j := range w.jobs {
				j.process(ctx, engine)

			}
		})
	}
	w.walk(root, "", 0, nil)
	close(w.jobs)
	w.flush(len(w.batch))
	pool.Wait()
	if ctx.Err() != nil {
		w.fail("cancelled")
	}
	w.Secrets = len(w.Findings)
	w.Duration = time.Since(start).Milliseconds()
	return w.Report, nil
}
