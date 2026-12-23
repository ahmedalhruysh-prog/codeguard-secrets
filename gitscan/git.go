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
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type Options struct {
	All                              bool
	Branch, Tag, Range, Since        string
	Workers, MaxCommits, MaxFindings int
	MaxFile, MaxTotal                int64
}

func Defaults() Options {
	return Options{Workers: 4, MaxCommits: 1000, MaxFindings: 10000, MaxFile: 10_000_000, MaxTotal: 500_000_000}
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
	return n <= 1 && o.Workers >= 1 && o.Workers <= 8 && o.MaxCommits >= 1 && o.MaxCommits <= 100000 && o.MaxFindings >= 1 && o.MaxFindings <= 10000 && o.MaxFile > 0 && o.MaxFile <= 64<<20 && o.MaxTotal > 0 && o.MaxTotal <= 10<<30
}

var invalid = errors.New("تعذّر التحقق من بيانات Git المحلية")

type repo struct {
	ctx       context.Context
	root, dir string
}

func open(ctx context.Context, root string) (repo, error) {
	root, err := filepath.Abs(root)
	if err != nil {
		return repo{}, invalid
	}
	r := repo{ctx, root, ".git"}
	if fi, e := os.Lstat(filepath.Join(root, r.dir)); os.IsNotExist(e) {
		r.dir = "."
	} else if e != nil || !fi.IsDir() {
		return repo{}, invalid
	}
	// نرفض مخازن الكائنات البديلة والمراجع إلى مجلدات عمل خارجية.
	for _, name := range []string{"HEAD", "objects", "refs", "config", "packed-refs", "shallow", "commondir", "info", "objects/info", "objects/info/alternates", "objects/pack", "info/grafts"} {
		fi, e := os.Lstat(filepath.Join(root, r.dir, name))
		if os.IsNotExist(e) && name != "HEAD" && name != "objects" && name != "refs" {
			continue
		}
		if e != nil || name == "commondir" || name == "objects/info/alternates" || name == "info/grafts" {
			return repo{}, invalid
		}
		switch name {
		case "objects", "refs", "info", "objects/info", "objects/pack":
			if !fi.IsDir() {
				return repo{}, invalid
			}
		default:
			if !fi.Mode().IsRegular() {
				return repo{}, invalid
			}
		}
	}
	// نفحص أنواع الملفات على دفعات حتى لا يصل Git إلى أنبوب أو رابط داخل مخزن الكائنات.
	budget := 500000
	for _, name := range []string{"objects", "refs"} {
		if err := checkDir(ctx, filepath.Join(root, r.dir, name), 0, &budget); err != nil {
			return repo{}, invalid
		}
	}
	return r, nil
}

func checkDir(ctx context.Context, path string, depth int, budget *int) error {
	if depth > 64 {
		return invalid
	}
	d, err := os.Open(path)
	if err != nil {
		return invalid
	}
	defer d.Close()
	for {
		if ctx.Err() != nil {
			return invalid
		}
		files, err := d.ReadDir(128)
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return invalid
		}
		*budget -= len(files)
		if *budget < 0 {
			return invalid
		}
		for _, item := range files {
			if item.IsDir() {
				if checkDir(ctx, filepath.Join(path, item.Name()), depth+1, budget) != nil {
					return invalid
				}
			} else if !item.Type().IsRegular() {
				return invalid
			}
		}
	}
}

// لا نورّث إعدادات Git أو بيانات المصادقة من البيئة. جميع الوسائط الديناميكية محصورة.
func (r repo) command(args ...string) *exec.Cmd {
	fixed := []string{"--no-pager", "--no-lazy-fetch", "--no-replace-objects", "--git-dir=" + r.dir, "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", "-c", "core.commitGraph=false", "-c", "core.multiPackIndex=false", "-c", "protocol.allow=never", "-c", "log.showSignature=false", "-c", "core.deltaBaseCacheLimit=8m"}
	c := exec.CommandContext(r.ctx, "git", append(fixed, args...)...)
	c.Dir = r.root
	c.Env = []string{"LC_ALL=C", "TZ=UTC", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_ATTR_NOSYSTEM=1", "GIT_ALLOW_PROTOCOL=", "GIT_NO_LAZY_FETCH=1", "GIT_TERMINAL_PROMPT=0", "GIT_OPTIONAL_LOCKS=0", "GIT_ALLOC_LIMIT=128m", "GIT_PROTOCOL_FROM_USER=0", "GIT_PAGER=cat"}
	return c
}

// لا نخزن تشخيص Git لأنه قد يحتوي على أسماء وقيم حساسة.
type diagnostic bool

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
		_ = c.Process.Kill()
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
		id, e := r.small("rev-parse", "--verify", "HEAD^{commit}")
		if e != nil {
			// نقبل رأساً رمزياً غير مولود فقط إذا لم توجد أي مراجع.
			head, e := r.small("symbolic-ref", "HEAD")
			refs, err := r.small("for-each-ref", "--count=1", "--format=%(objectname)")
			if e == nil && err == nil && strings.HasPrefix(head, "refs/heads/") && refs == "" {
				return nil, nil
			}
			return nil, invalid
		}
		if !oid.MatchString(id) {
			return nil, invalid
		}
		args = append(args, id)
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
