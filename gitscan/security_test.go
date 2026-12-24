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

func TestCancelRunningGit(t *testing.T) {
	p := create(t)
	p.write("a", "ordinary")
	p.commit()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r, err := open(ctx, p.root)
	if err != nil {
		t.Fatal("تعذّر إنشاء نسخة المراجع")
	}
	defer os.RemoveAll(r.root)
	b, err := r.startBatch()
	if err != nil {
		t.Fatal("تعذر إنشاء عملية Git")
	}
	cancel()
	done := make(chan error, 1)
	go func() { done <- b.cmd.Wait() }()
	select {
	case err := <-done:
		if err == nil || b.cmd.ProcessState == nil {
			t.Fatal("لم ينته العامل الملغى")
		}
	case <-time.After(10 * time.Second):
		b.input.Close()
		t.Fatal("لم تنته عملية Git في المهلة")
	}
}

func TestNestedTreeAndSHA256(t *testing.T) {
	p := project{t, t.TempDir()}
	p.git("init", "-q", "-b", "base", "--object-format=sha256")
	p.git("config", "user.email", "synthetic@example.invalid")
	p.git("config", "user.name", "synthetic")
	if os.Mkdir(filepath.Join(p.root, "nested"), 0700) != nil {
		t.Fatal("تعذّر إعداد الشجرة")
	}
	p.write("nested/file", "password="+secret)
	p.commit()
	if s := p.scan(Defaults()); !s.Complete || s.Entries != 1 || len(s.Findings) != 1 || s.Findings[0].File != 1 || len(s.Findings[0].Commit) != 64 {
		t.Fatal("إخفاق التحقق من شجرة متداخلة")
	}
	p.write(".git/refs/heads/missing", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n")
	o := Defaults()
	o.All = true
	if s := p.scan(o); s.Complete {
		t.Fatal("مرجع إلى كائن مفقود")
	}
}

func TestLocalSettingsIgnored(t *testing.T) {
	p := create(t)
	p.write("a", "password="+secret)
	p.commit()
	p.write(".git/config", "[core]\nrepositoryformatversion=999\nworktree=unrelated\n[extensions]\nunknownFeature=true\n")
	if s := p.scan(Defaults()); !s.Complete || len(s.Findings) != 1 {
		t.Fatal("تأثرت نسخة الفحص بإعدادات المشروع")
	}
}
