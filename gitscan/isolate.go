package gitscan

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// ننشئ دليلاً خاصاً لا يقرأ Git فيه إعدادات المشروع أو الخطافات أو سجلات المراجع.
type snapshot struct {
	ctx         context.Context
	source, dir string
	mount       uint64
	entries     int
	remaining   int64
	hashLen     int
	objects     bool
}

func (s *snapshot) check(path string) error {
	mount, err := identity(path)
	if err != nil || mount != s.mount {
		return invalid
	}
	return nil
}

func (s *snapshot) copyRef(name string) error {
	if !filepath.IsLocal(name) {
		return invalid
	}
	src, err := os.Open(filepath.Join(s.source, name))
	if err != nil {
		return invalid
	}
	defer src.Close()
	limit := min(s.remaining, int64(4096))
	if name == "packed-refs" || name == "shallow" {
		limit = s.remaining
	}
	data, err := io.ReadAll(io.LimitReader(src, limit+1))
	if err != nil || int64(len(data)) > limit || len(data) == 0 {
		return invalid
	}
	s.remaining -= int64(len(data))
	for line := range bytes.Lines(data) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 || line[0] == '#' {
			continue
		}
		if target, ok := bytes.CutPrefix(line, []byte("ref: ")); ok {
			if !bytes.HasPrefix(target, []byte("refs/")) || bytes.Contains(target, []byte("..")) || bytes.ContainsAny(target, "\\:\x00") {
				return invalid
			}
			continue
		}
		id, _, _ := bytes.Cut(bytes.TrimPrefix(line, []byte("^")), []byte(" "))
		if !oid.Match(id) || s.hashLen != 0 && s.hashLen != len(id) {
			return invalid
		}
		s.hashLen = len(id)
	}
	return os.WriteFile(filepath.Join(s.dir, name), data, 0600)
}

func (s *snapshot) walk(name string, depth int, refs bool) error {
	if depth > 64 {
		return invalid
	}
	if refs && os.Mkdir(filepath.Join(s.dir, name), 0700) != nil {
		return invalid
	}
	d, err := os.Open(filepath.Join(s.source, name))
	if err != nil {
		return invalid
	}
	defer d.Close()
	for {
		if s.ctx.Err() != nil {
			return invalid
		}
		items, err := d.ReadDir(128)
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return invalid
		}
		s.entries -= len(items)
		if s.entries < 0 {
			return invalid
		}
		for _, item := range items {
			if !filepath.IsLocal(item.Name()) {
				return invalid
			}
			child := filepath.Join(name, item.Name())
			if s.check(filepath.Join(s.source, child)) != nil {
				return invalid
			}
			switch {
			case item.IsDir():
				if s.walk(child, depth+1, refs) != nil {
					return invalid
				}
			case !item.Type().IsRegular():
				return invalid
			case refs:
				if s.copyRef(child) != nil {
					return invalid
				}
			default:
				s.objects = true
			}
		}
	}
}

func open(ctx context.Context, root string) (repo, error) {
	root, err := filepath.Abs(root)
	if err != nil {
		return repo{}, invalid
	}
	mount, err := identity(root)
	if err != nil {
		return repo{}, invalid
	}
	source := filepath.Join(root, ".git")
	if fi, e := os.Lstat(source); os.IsNotExist(e) {
		source = root
	} else if e != nil || !fi.IsDir() {
		return repo{}, invalid
	}
	s := snapshot{ctx: ctx, source: source, mount: mount, entries: 500000, remaining: 16 << 20}
	if s.check(source) != nil {
		return repo{}, invalid
	}
	// يُنشأ الدليل المؤقت خارج الشجرة المدخلة.
	base, err := filepath.Abs(os.TempDir())
	if err != nil {
		return repo{}, invalid
	}
	if rel, e := filepath.Rel(root, base); e == nil && filepath.IsLocal(rel) {
		return repo{}, invalid
	}
	dir, err := os.MkdirTemp(base, "codeguard-")
	if err != nil {
		return repo{}, invalid
	}
	success := false
	defer func() {
		if !success {
			os.RemoveAll(dir)
		}
	}()
	s.dir = dir
	for _, name := range []string{"commondir", "reftable", "objects", "refs", "objects/info", "objects/info/alternates", "info", "info/grafts", "HEAD", "packed-refs", "shallow"} {
		path := filepath.Join(source, name)
		fi, e := os.Lstat(path)
		if os.IsNotExist(e) && name != "HEAD" && name != "objects" && name != "refs" {
			continue
		}
		if e != nil || s.check(path) != nil {
			return repo{}, invalid
		}
		switch name {
		case "commondir", "reftable", "objects/info/alternates", "info/grafts":
			return repo{}, invalid
		case "objects", "refs", "info", "objects/info":
			if !fi.IsDir() {
				return repo{}, invalid
			}
		default:
			if !fi.Mode().IsRegular() || s.copyRef(name) != nil {
				return repo{}, invalid
			}
		}
	}
	if s.walk("objects", 0, false) != nil || s.walk("refs", 0, true) != nil {
		return repo{}, invalid
	}
	config := "[core]\n bare = true\n"
	if s.hashLen == 64 {
		config += " repositoryformatversion = 1\n[extensions]\n objectformat = sha256\n"
	}
	if os.WriteFile(filepath.Join(dir, "config"), []byte(config), 0600) != nil {
		return repo{}, invalid
	}
	success = true
	return repo{ctx: ctx, root: dir, objects: filepath.Join(source, "objects"), empty: !s.objects && s.hashLen == 0}, nil
}

func (r repo) validateHead() error {
	head, e := r.small("rev-parse", "--verify", "HEAD^{commit}")
	if e == nil && oid.MatchString(head) {
		return nil
	}
	if !r.empty {
		return invalid
	}
	ref, e := r.small("symbolic-ref", "HEAD")
	if e != nil || !strings.HasPrefix(ref, "refs/heads/") || !validRef(strings.TrimPrefix(ref, "refs/heads/")) {
		return invalid
	}
	return nil
}
