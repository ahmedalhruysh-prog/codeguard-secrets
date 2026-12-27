package gitscan

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/ahmedalhruysh-prog/codeguard-secrets/scan"
)

type Finding struct {
	FileToken string `json:"-"`
	Commit    string `json:"commit"`
	File      int    `json:"fileId"`
	scan.Finding
}

type Report struct {
	Head      string         `json:"-"`
	Version   string         `json:"version"`
	Complete  bool           `json:"complete"`
	Commits   int            `json:"commits"`
	Objects   int            `json:"objects"`
	Entries   int            `json:"entries"`
	ReadBytes int64          `json:"readBytes"`
	Duration  int64          `json:"durationMs"`
	Errors    map[string]int `json:"errors"`
	Excluded  map[string]int `json:"excluded"`
	Findings  []Finding      `json:"findings"`
}

func (r *Report) fail(reason string) { r.Complete = false; r.Errors[reason]++ }

type Engine interface {
	ScanTo(io.Reader, string, func(scan.Finding) bool) error
}

type blob struct {
	entry
	hits    []scan.Finding
	failure string
	read    int64
	done    chan struct{}
}

// يستخدم كل عامل أنبوباً خاصاً به، ولا تُرسل إليه أسماء الملفات أو المراجع.
type batch struct {
	cmd    *command
	input  io.WriteCloser
	output *bufio.Reader
}

func (r repo) startBatch() (*batch, error) {
	c := r.command("cat-file", "--batch")
	in, err := c.StdinPipe()
	if err != nil {
		return nil, invalid
	}
	out, err := c.StdoutPipe()
	if err != nil || c.Start() != nil {
		in.Close()
		return nil, invalid
	}
	return &batch{c, in, bufio.NewReaderSize(out, 8192)}, nil
}

func (b *batch) close() {
	b.input.Close()
	_ = b.cmd.Cancel()
	_ = b.cmd.Wait()
}

type reader struct {
	ctx context.Context
	*io.LimitedReader
}

func (r reader) RemainingBytes() int64 { return r.N }
func (r reader) Read(p []byte) (int, error) {
	if r.ctx.Err() != nil {
		return 0, r.ctx.Err()
	}
	return r.LimitedReader.Read(p)
}

func (b *batch) inspect(ctx context.Context, j *blob, e Engine, limit int) error {
	if _, err := io.WriteString(b.input, j.id+"\n"); err != nil {
		return invalid
	}
	header, err := b.output.ReadSlice('\n')
	if err != nil || string(header) != j.id+" blob "+strconv.FormatInt(j.size, 10)+"\n" {
		return invalid
	}
	// نتحقق من تطابق هوية الكائن وفق صيغة المستودع دون نشر تجزئة المحتوى.
	h := objectHash(j.id, "blob", j.size)
	src := reader{ctx, &io.LimitedReader{R: io.TeeReader(b.output, h), N: j.size}}
	defer func() { j.read = j.size - src.N }()
	err = e.ScanTo(src, "", func(f scan.Finding) bool {
		if len(j.hits) >= limit {
			return false
		}
		j.hits = append(j.hits, f)
		return true
	})
	if _, drain := io.Copy(io.Discard, src); drain != nil || src.N != 0 {
		return invalid
	}
	end, readErr := b.output.ReadByte()
	if readErr != nil || end != '\n' || fmt.Sprintf("%x", h.Sum(nil)) != j.id {
		return invalid
	}
	var limited scan.Limits
	switch {
	case errors.Is(err, scan.ErrLimit):
		j.failure = "findings"
	case errors.As(err, &limited):
		j.failure = "coverage"
	case err != nil:
		j.failure = "scan"
	}
	return nil
}

func (r repo) worker(e Engine, limit int, jobs <-chan *blob) {
	var b *batch
	defer func() {
		if b != nil {
			b.close()
		}
	}()
	for j := range jobs {
		if b == nil {
			b, _ = r.startBatch()
		}
		if b == nil || b.inspect(r.ctx, j, e, limit) != nil {
			j.failure = "object"
			j.hits = nil
			if b != nil {
				b.close()
				b = nil
			}
		}
		close(j.done)
	}
}

type location struct {
	token  string
	id     string
	number int
	data   *blob
	first  bool
}

type walk struct {
	currentRoot, lastRoot string
	previous              []location
	repo
	*Report
	opts          Options
	jobs          chan *blob
	cache         map[string]*blob
	pending       []location
	reserved      int64
	meta          *batch
	trees         map[string]bool
	metaRemaining int64
}

var stop = errors.New("بلوغ حد الفحص")

// يستهلك المنسق النتائج بترتيب اللقطات، مهما تغير ترتيب انتهاء العمال.
func (w *walk) flush() error {
	full := false
	for _, p := range w.pending {
		j := p.data
		<-j.done
		if p.first {
			w.ReadBytes += j.read
			if j.failure != "object" {
				w.Objects++
			}
			if j.failure != "" {
				w.fail(j.failure)
			}
			if j.failure == "findings" {
				full = true
			}
		}
		for _, hit := range j.hits {
			if len(w.Findings) >= w.opts.MaxFindings {
				full = true
				break
			}
			hit.Fingerprint = fmt.Sprintf("%x", sha256.Sum256([]byte(fmt.Sprintf("git-v1:%s:%d:%s", p.id, p.number, hit.Fingerprint))))
			w.Findings = append(w.Findings, Finding{Commit: p.id, File: p.number, Finding: hit, FileToken: p.token})
		}
	}
	clear(w.pending)
	w.pending = w.pending[:0]
	if full {
		if w.Errors["findings"] == 0 {
			w.fail("findings")
		}
		return stop
	}
	return nil
}

func (w *walk) tree(id string) error {
	if err := w.verify(id, "commit"); err != nil {
		return err
	}
	// نعيد استعمال آخر شجرة صغيرة سليمة فقط، ولا نحتفظ بالمسارات أو محتوى الملفات.
	// يبقى التحقق من كل التزام ومن هويّة الشجرة سابقاً لإعادة الاستعمال.
	if w.currentRoot != "" && w.currentRoot == w.lastRoot {
		for _, p := range w.previous {
			if w.ctx.Err() != nil {
				return invalid
			}
			if w.Entries >= 1_000_000 {
				w.fail("entries")
				return stop
			}
			w.Entries++
			p.id = id
			p.first = false
			if err := w.queue(p); err != nil {
				return err
			}
		}
		return nil
	}
	clear(w.previous)
	w.previous = w.previous[:0]
	w.lastRoot = ""
	eligible := true
	number := 0
	err := w.stream([]string{"ls-tree", "-rltz", id, "--"}, func(b *bufio.Reader) error {
		for {
			row, err := b.ReadSlice(0)
			if err == io.EOF && len(row) == 0 {
				return nil
			}
			if err != nil {
				return invalid
			}
			if w.Entries >= 1_000_000 {
				w.fail("entries")
				return stop
			}
			item, err := parseEntry(row)
			if err != nil {
				return err
			}
			if item.skip == "tree" {
				if err := w.verify(item.id, "tree"); err != nil {
					return err
				}
				continue
			}
			number++
			w.Entries++
			if item.skip != "" {
				eligible = false
				w.Excluded[item.skip]++
				continue
			}
			if item.size > w.opts.MaxFile {
				eligible = false
				w.Excluded["size"]++
				w.fail("size")
				continue
			}
			j, ok := w.cache[item.id]
			if !ok {
				if len(w.cache) >= w.opts.MaxObjects {
					w.fail("objects")
					return stop
				}
				if item.size > w.opts.MaxTotal-w.reserved {
					w.fail("bytes")
					return stop
				}
				w.reserved += item.size
				j = &blob{entry: item, done: make(chan struct{})}
				w.cache[item.id] = j
				w.jobs <- j
			} else if j.size != item.size {
				return invalid
			}
			var token string
			if w.opts.FileToken != nil {
				_, path, _ := bytes.Cut(row[:len(row)-1], []byte{'\t'})
				token = w.opts.FileToken(path)
			}
			p := location{token, id, number, j, !ok}
			if eligible && number <= min(2048, w.opts.MaxObjects) {
				w.previous = append(w.previous, p)
			} else {
				eligible = false
			}
			if err := w.queue(p); err != nil {
				return err
			}
		}
	})
	if err == nil && eligible {
		w.lastRoot = w.currentRoot
	}
	return err
}

func (w *walk) queue(p location) error {
	w.pending = append(w.pending, p)
	if len(w.pending) >= 8 {
		return w.flush()
	}
	return nil
}

// Scan يفحص الملفات المتعقبة فقط. يجب أن يكون المحرك آمناً للاستعمال المتزامن.
func Scan(ctx context.Context, root string, e Engine, o Options) (out Report) {
	start := time.Now()
	out = Report{Version: "git-1", Complete: true, Errors: map[string]int{}, Excluded: map[string]int{}, Findings: []Finding{}}
	if o.MaxObjects == 0 {
		o.MaxObjects = 100000
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	defer func() {
		if ctx.Err() != nil {
			out.fail("cancelled")
		}
		out.Duration = time.Since(start).Milliseconds()
	}()
	if !o.Valid() || e == nil {
		out.fail("options")
		return
	}
	r, err := open(ctx, root)
	if err != nil {
		out.fail("repository")
		return
	}
	defer os.RemoveAll(r.root)
	if r.validateHead() != nil {
		out.fail("revision")
		return
	}
	if o.FileToken != nil && !r.empty {
		out.Head, err = r.small("rev-parse", "--verify", "HEAD^{commit}")
		if err != nil || !oid.MatchString(out.Head) {
			out.fail("revision")
			return
		}
	}
	shallow, err := r.small("rev-parse", "--is-shallow-repository")
	if err != nil {
		out.fail("repository")
		return
	}
	if shallow == "true" {
		out.fail("shallow")
	}
	args, err := r.revisions(o)
	if err != nil {
		out.fail("revision")
		return
	}
	if args == nil {
		return
	}
	meta, err := r.startBatch()
	if err != nil {
		out.fail("history")
		return
	}
	defer meta.close()
	w := walk{meta: meta, trees: map[string]bool{}, metaRemaining: 256 << 20, repo: r, Report: &out, opts: o, cache: make(map[string]*blob), jobs: make(chan *blob, o.Workers)}
	var group sync.WaitGroup
	for range o.Workers {
		group.Go(func() { r.worker(e, o.MaxFindings, w.jobs) })
	}
	err = r.stream(args, func(b *bufio.Reader) error {
		for {
			line, err := b.ReadSlice('\n')
			if err == io.EOF && len(line) == 0 {
				return nil
			}
			if err != nil {
				return invalid
			}
			id := string(line[:len(line)-1])
			if !oid.MatchString(id) {
				return invalid
			}
			if w.Commits >= o.MaxCommits {
				w.fail("commits")
				return stop
			}
			if o.OnCommit != nil {
				o.OnCommit(id)
			}
			if err := w.tree(id); err != nil {
				return err
			}
			w.Commits++
		}
	})
	close(w.jobs)
	_ = w.flush()
	group.Wait()
	if err != nil && err != stop {
		out.fail("history")
	}
	return
}
