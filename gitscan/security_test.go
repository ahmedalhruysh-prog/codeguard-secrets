package gitscan

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ahmedalhruysh-prog/codeguard-secrets/detectors"
)

func TestConfigIsolation(t *testing.T) {
	for _, section := range []string{"include", "includeIf \"onbranch:base\""} {
		t.Run(section, func(t *testing.T) {
			p := create(t)
			p.write("a", "password="+secret)
			p.commit()
			outside := filepath.Join(t.TempDir(), "unrelated")
			if os.WriteFile(outside, []byte("[invalid\n"), 0600) != nil {
				t.Fatal("تهيئة الملف")
			}
			p.write(".git/config", "["+section+"]\n path = \""+filepath.ToSlash(outside)+"\"\n")
			if s := p.scan(Defaults()); !s.Complete || len(s.Findings) != 1 {
				t.Fatal("تأثر الفحص بإعداد خارجي")
			}
		})
	}
}

func TestUnsafeMetadata(t *testing.T) {
	for _, kind := range []string{"hardlink", "lost-branch", "bad-head", "missing-head", "missing-tree", "tree", "commit"} {
		t.Run(kind, func(t *testing.T) {
			p := create(t)
			p.write("a", "clean")
			first := p.commit()
			tree := p.git("rev-parse", "HEAD^{tree}")
			p.write("a", "password="+secret)
			last := p.commit()
			object := func(id string) string { return filepath.Join(p.root, ".git", "objects", id[:2], id[2:]) }
			var err error
			switch kind {
			case "hardlink":
				err = os.Link(object(first), filepath.Join(t.TempDir(), "copy"))
			case "lost-branch":
				err = os.Remove(filepath.Join(p.root, ".git", "refs", "heads", "base"))
			case "bad-head":
				p.write(".git/HEAD", "not-a-ref\n")
			case "missing-head":
				err = os.Remove(filepath.Join(p.root, ".git", "HEAD"))
			case "missing-tree":
				err = os.Remove(object(tree))
			default:
				dst, src := last, first
				if kind == "tree" {
					dst, src = p.git("rev-parse", "HEAD^{tree}"), tree
				}
				data, e := os.ReadFile(object(src))
				if e != nil || os.Chmod(object(dst), 0600) != nil {
					t.Fatal("تهيئة الكائن")
				}
				err = os.WriteFile(object(dst), data, 0600)
			}
			if err != nil {
				t.Fatal("تهيئة التلف")
			}
			for _, all := range []bool{false, true} {
				o := Defaults()
				o.All = all
				if s := p.scan(o); s.Complete {
					t.Errorf("تقرير مكتمل رغم النقص مع all=%v", all)
				}
			}
		})
	}
}

func TestDeadline(t *testing.T) {
	p := create(t)
	for i := range 12 {
		p.write("a", string(rune('a'+i)))
		p.commit()
	}
	for range 5 {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Millisecond)
		r := Scan(ctx, p.root, detectors.Default(), Defaults())
		cancel()
		if r.Complete || r.Errors["cancelled"] == 0 {
			t.Fatal("غياب إشارة الإلغاء")
		}
	}
}
