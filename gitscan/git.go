// تفحص حزمة gitscan لقطات Git المحلية عبر أوامر قراءة محددة دون معالجة نسخة العمل.
package gitscan

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type Options struct {
	// تشتق جهة موثوقة معرّفاً دون الاحتفاظ بالمسار المستعار.
	OnCommit                                     func(string)        `json:"-"`
	FileToken                                    func([]byte) string `json:"-"`
	All                                          bool
	Branch, Tag, Range, Since                    string
	Workers, MaxCommits, MaxFindings, MaxObjects int
	MaxFile, MaxTotal                            int64
}

func Defaults() Options {
	return Options{MaxObjects: 100000, Workers: 4, MaxCommits: 1000, MaxFindings: 10000, MaxFile: 10_000_000, MaxTotal: 500_000_000}
}

var oid = regexp.MustCompile("^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
var ref = regexp.MustCompile(`^[\pL\pN_][\pL\pN_./-]{0,254}$`)

func validRef(s string) bool {
	if !ref.MatchString(s) || strings.Contains(s, "..") {
		return false
	}
	for part := range strings.SplitSeq(s, "/") {
		if part == "" || strings.HasPrefix(part, ".") || strings.HasSuffix(part, ".") || strings.HasSuffix(part, ".lock") {
			return false
		}
	}
	return true
}

func (o Options) Valid() bool {
	n := 0
	if o.All {
		n++
	}
	for _, s := range []string{o.Branch, o.Tag} {
		if s != "" {
			if !validRef(s) {
				return false
			}
			n++
		}
	}
	if o.Range != "" {
		a, b, ok := strings.Cut(o.Range, "..")
		if !ok || !oid.MatchString(a) || !oid.MatchString(b) || len(a) != len(b) {
			return false
		}
		n++
	}
	if o.Since != "" {
		if _, err := time.Parse(time.DateOnly, o.Since); err != nil {
			return false
		}
	}
	return o.MaxObjects >= 0 && o.MaxObjects <= 100000 && n <= 1 && o.Workers >= 1 && o.Workers <= 8 && o.MaxCommits >= 1 && o.MaxCommits <= 100000 && o.MaxFindings >= 1 && o.MaxFindings <= 10000 && o.MaxFile > 0 && o.MaxFile <= 64<<20 && o.MaxTotal > 0 && o.MaxTotal <= 10<<30
}

var invalid = errors.New("تعذّر التحقق من بيانات Git المحلية")

type repo struct {
	ctx           context.Context
	root, objects string
	empty         bool
}

// لا نورّث إعدادات Git أو بيانات المصادقة من البيئة. جميع الوسائط الديناميكية محصورة.
type command struct {
	*exec.Cmd
	release func()
}

func (c *command) Wait() error {
	defer c.release()
	return c.Cmd.Wait()
}

func (r repo) command(args ...string) *command {
	fixed := []string{"--no-pager", "--no-lazy-fetch", "--no-replace-objects", "--git-dir=.", "-c", "core.hooksPath=disabled-hooks", "-c", "core.fsmonitor=false", "-c", "core.commitGraph=false", "-c", "core.multiPackIndex=false", "-c", "protocol.allow=never", "-c", "log.showSignature=false", "-c", "core.deltaBaseCacheLimit=8m"}
	c := exec.CommandContext(r.ctx, "git", append(fixed, args...)...)
	c.Dir = r.root
	c.Env = []string{"LC_ALL=C", "TZ=UTC", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + os.DevNull, "GIT_OBJECT_DIRECTORY=" + r.objects, "GIT_ATTR_NOSYSTEM=1", "GIT_ALLOW_PROTOCOL=", "GIT_NO_LAZY_FETCH=1", "GIT_TERMINAL_PROMPT=0", "GIT_OPTIONAL_LOCKS=0", "GIT_ALLOC_LIMIT=128m", "GIT_PROTOCOL_FROM_USER=0", "GIT_PAGER=cat"}
	return &command{Cmd: c, release: func() {}}
}

// لا نخزن تشخيص Git لأنه قد يحتوي على أسماء وقيم حساسة.
type diagnostic bool

// يكفي مخزن صغير لتصريف التشخيص دون الاحتفاظ به أو عرضه.
func (d *diagnostic) ReadFrom(src io.Reader) (int64, error) {
	var buf [512]byte
	defer clear(buf[:])
	var total int64
	for {
		n, err := src.Read(buf[:])
		total += int64(n)
		if n > 0 {
			*d = true
		}
		if err == io.EOF {
			return total, nil
		}
		if err != nil {
			return total, err
		}
	}
}

func (d *diagnostic) Write(p []byte) (int, error) { *d = true; return len(p), nil }

// عند التوقف المبكر نغلق الأنبوب وننتظر انتهاء الابن حتى لا تبقى عمليات معلقة.
func (r repo) stream(args []string, read func(*bufio.Reader) error) error {
	c := r.command(args...)
	var warning diagnostic
	c.Stderr = &warning
	pipe, err := c.StdoutPipe()
	if err != nil || c.Start() != nil {
		return invalid
	}
	err = read(bufio.NewReaderSize(pipe, 8192))
	if err != nil {
		_ = c.Cancel()
	}
	if (c.Wait() != nil || bool(warning)) && err == nil {
		return invalid
	}
	return err
}

func (r repo) small(args ...string) (string, error) {
	var out []byte
	err := r.stream(args, func(b *bufio.Reader) error {
		var err error
		out, err = io.ReadAll(io.LimitReader(b, 257))
		if err != nil || len(out) > 256 {
			return invalid
		}
		return nil
	})
	return strings.TrimSpace(string(out)), err
}

func (r repo) revisions(o Options) ([]string, error) {
	args := []string{"rev-list", "--max-count=" + strconv.Itoa(o.MaxCommits+1)}
	if o.Since != "" {
		args = append(args, "--since-as-filter="+o.Since+"T00:00:00Z")
	}
	switch {
	case o.All:
		args = append(args, "--single-worktree", "--all")
	case o.Branch != "":
		args = append(args, "refs/heads/"+o.Branch)
	case o.Tag != "":
		args = append(args, "refs/tags/"+o.Tag)
	case o.Range != "":
		args = append(args, o.Range)
	default:
		if r.empty {
			return nil, nil
		}
		args = append(args, "HEAD")

	}
	return append(args, "--"), nil
}

type entry struct {
	id   string
	size int64
	skip string
}

func parseEntry(row []byte) (entry, error) {
	meta, path, ok := bytes.Cut(row, []byte{'\t'})
	if !ok || len(path) < 2 || len(path) > 4097 || len(meta) > 128 {
		return entry{}, invalid
	}
	f := strings.Fields(string(meta))
	if len(f) != 4 || !oid.MatchString(f[2]) {
		return entry{}, invalid
	}
	switch f[0] {
	case "040000":
		if f[1] != "tree" {
			return entry{}, invalid
		}
		return entry{id: f[2], skip: "tree"}, nil
	case "160000":
		return entry{skip: "submodule"}, nil
	case "120000":
		return entry{skip: "symlink"}, nil
	case "100644", "100755":
	default:
		return entry{}, invalid
	}
	n, err := strconv.ParseInt(f[3], 10, 64)
	if err != nil || n < 0 || f[1] != "blob" {
		return entry{}, invalid
	}
	return entry{id: f[2], size: n}, nil
}
