package gitscan

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/ahmedalhruysh-prog/codeguard-secrets/detectors"
)

type project struct {
	testing.TB
	root string
}

func (p project) git(args ...string) string {
	p.Helper()
	c := exec.Command("git", args...)
	c.Dir = p.root
	c.Env = []string{"GIT_CONFIG_GLOBAL=" + os.DevNull, "GIT_CONFIG_NOSYSTEM=1", "GIT_AUTHOR_DATE=2025-03-01T00:00:00Z", "GIT_COMMITTER_DATE=2025-03-01T00:00:00Z", "PATH=" + os.Getenv("PATH")}
	out, err := c.Output()
	if err != nil {
		p.Fatal("فشل إعداد مستودع الاختبار", args[0])
	}
	return strings.TrimSpace(string(out))
}
func create(t testing.TB) project {
	p := project{t, t.TempDir()}
	p.git("init", "-q", "-b", "base")
	p.git("config", "user.email", "private-author@example.invalid")
	p.git("config", "user.name", "private-author")
	return p
}
func (p project) write(name, data string) {
	if os.WriteFile(filepath.Join(p.root, name), []byte(data), 0600) != nil {
		p.Fatal("فشل إنشاء العينة")
	}
}
func (p project) commit() string {
	p.git("add", "-A")
	p.git("commit", "-qm", "private-message")
	return p.git("rev-parse", "HEAD")
}

const secret = "synthetic-password-canary"

func (p project) scan(o Options) Report {
	return Scan(context.Background(), p.root, detectors.Default(), o)
}

func TestSnapshots(t *testing.T) {
	p := create(t)
	if r := p.scan(Defaults()); !r.Complete || r.Commits != 0 {
		t.Fatal("مستودع فارغ")
	}
	encoded := base64.StdEncoding.EncodeToString([]byte("password=" + secret))
	p.write("private-path", "password="+secret+" password=synthetic-second\n"+encoded)
	first := p.commit()
	p.git("tag", "-a", "old", "-m", "private-message")
	p.git("mv", "private-path", "عربي جديد")
	p.git("add", "عربي جديد")
	second := p.commit()
	p.git("rm", "عربي جديد")
	p.write("clean", "ordinary")
	last := p.commit()
	p.git("gc", "--prune=now")
	o := Defaults()
	r := p.scan(o)
	if !r.Complete || r.Commits != 3 || r.Objects != 2 || len(r.Findings) != 6 || r.Findings[0].Commit != second || r.Findings[3].Commit != first {
		t.Fatalf("إخفاق تتبع اللقطات %v %d", r.Errors, len(r.Findings))
	}
	data, _ := json.Marshal(r)
	for _, marker := range []string{secret, "synthetic-second", encoded, "private-", "عربي"} {
		if bytes.Contains(data, []byte(marker)) {
			t.Fatal("تسريب")
		}
	}
	seen := map[string]bool{}
	for _, h := range r.Findings {
		if h.Path != nil || seen[h.Fingerprint] {
			t.Fatal("هوية موقع غير سليمة")
		}
		seen[h.Fingerprint] = true
	}
	o.Workers = 1
	if s := p.scan(o); !s.Complete || !reflect.DeepEqual(s.Findings, r.Findings) {
		t.Fatal("عدم ثبات النتائج")
	}
	o.Range = first + ".." + last
	if s := p.scan(o); !s.Complete || s.Commits != 2 || len(s.Findings) != 3 {
		t.Fatal("النطاق")
	}
	o.Range = ""
	o.Tag = "old"
	if s := p.scan(o); !s.Complete || s.Commits != 1 || len(s.Findings) != 3 {
		t.Fatal("الوسم")
	}
	o.Tag = ""
	o.Since = "2026-01-01"
	if s := p.scan(o); !s.Complete || s.Commits != 0 {
		t.Fatal("التاريخ")
	}
}

func TestRefsMerge(t *testing.T) {
	p := create(t)
	p.write("a", "clean")
	p.commit()
	p.git("checkout", "-qb", "side")
	p.write("a", "password="+secret)
	p.commit()
	p.git("checkout", "base")
	p.write("b", "ordinary")
	p.commit()
	o := Defaults()
	if s := p.scan(o); !s.Complete || len(s.Findings) != 0 {
		t.Fatalf("النطاق الافتراضي، الأخطاء %v، الالتزامات %d، الكائنات %d، النتائج %d، الزمن %d", s.Errors, s.Commits, s.Objects, len(s.Findings), s.Duration)
	}
	o.Branch = "side"
	if s := p.scan(o); !s.Complete || len(s.Findings) != 1 {
		t.Fatalf("فرع، الأخطاء %v، الالتزامات %d، الكائنات %d، النتائج %d، الزمن %d", s.Errors, s.Commits, s.Objects, len(s.Findings), s.Duration)
	}
	o = Defaults()
	o.All = true
	if s := p.scan(o); !s.Complete || len(s.Findings) != 1 || s.Commits != 3 {
		t.Fatalf("المراجع، الأخطاء %v، الالتزامات %d، الكائنات %d، النتائج %d، الزمن %d", s.Errors, s.Commits, s.Objects, len(s.Findings), s.Duration)
	}
	p.git("merge", "--no-ff", "side", "-m", "merge")
	if s := p.scan(o); !s.Complete || s.Commits != 4 || len(s.Findings) != 2 || s.Objects != 3 {
		t.Fatalf("الدمج، الأخطاء %v، الالتزامات %d، الكائنات %d، النتائج %d، الزمن %d", s.Errors, s.Commits, s.Objects, len(s.Findings), s.Duration)
	}
	p.git("checkout", "-qb", "temporary")
	p.write("a", "password=synthetic-tag")
	p.commit()
	p.git("tag", "only")
	p.git("checkout", "base")
	p.git("branch", "-D", "temporary")
	if s := p.scan(o); !s.Complete || len(s.Findings) != 3 {
		t.Fatalf("التزام لا يصل إليه سوى وسم، الأخطاء %v، الالتزامات %d، الكائنات %d، النتائج %d، الزمن %d", s.Errors, s.Commits, s.Objects, len(s.Findings), s.Duration)
	}
}

func TestPartial(t *testing.T) {
	p := create(t)
	p.write("a", "password="+secret)
	p.commit()
	p.write("b", "password="+secret)
	p.commit()
	for reason, apply := range map[string]func(*Options){
		"commits":  func(o *Options) { o.MaxCommits = 1 },
		"findings": func(o *Options) { o.MaxFindings = 1 },
		"bytes":    func(o *Options) { o.MaxTotal = 1 },
		"size":     func(o *Options) { o.MaxFile = 1 },
	} {
		o := Defaults()
		apply(&o)
		if r := p.scan(o); r.Complete || r.Errors[reason] == 0 || len(r.Findings) > o.MaxFindings {
			t.Fatal(reason)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if r := Scan(ctx, p.root, detectors.Default(), Defaults()); r.Complete || r.Errors["cancelled"] == 0 {
		t.Fatal("الإلغاء")
	}
	shallow := project{t, t.TempDir()}
	shallow.git("clone", "--depth=1", "--no-local", filepath.ToSlash(p.root), ".")
	if s := shallow.scan(Defaults()); s.Complete || s.Errors["shallow"] == 0 {
		t.Fatal("تاريخ ضحل")
	}
	id := p.git("rev-parse", "HEAD:a")
	if err := os.Chmod(filepath.Join(p.root, ".git", "objects", id[:2], id[2:]), 0600); err != nil {
		t.Fatal("تهيئة التلف")
	}
	p.write(".git/objects/"+id[:2]+"/"+id[2:], "corrupt")
	if s := p.scan(Defaults()); s.Complete {
		t.Fatal("كائن تالف")
	}
}

func TestIsolation(t *testing.T) {
	p := create(t)
	p.write("a", "password="+secret)
	p.write(".gitattributes", "a filter=unsafe diff=unsafe")
	p.commit()
	p.git("update-index", "--add", "--cacheinfo", "120000,"+p.git("rev-parse", "HEAD:a")+",link")
	p.git("commit", "-qm", "link")
	for _, name := range []string{"filter.unsafe.smudge", "diff.unsafe.textconv", "core.fsmonitor", "core.alternateRefsCommand"} {
		p.git("config", name, "touch unexpected")
	}
	t.Setenv("GIT_DIR", "invalid")
	if s := p.scan(Defaults()); !s.Complete || s.Excluded["symlink"] != 1 || len(s.Findings) != 2 {
		t.Fatal("العزل")
	}
	if _, err := os.Stat(filepath.Join(p.root, "unexpected")); !os.IsNotExist(err) {
		t.Fatal("تنفيذ خارجي")
	}
	for _, v := range []string{"--all", "a..b", "x;id", "@{1}", "../a", "a\n", "a.lock", "refs//bad"} {
		o := Defaults()
		o.Branch = v
		if o.Valid() {
			t.Fatal("قبول مرجع غير صالح")
		}
	}
}

func FuzzTree(f *testing.F) {
	f.Add([]byte("100644 blob " + strings.Repeat("1", 40) + " 12\tname\x00"))
	f.Add([]byte{0})
	f.Fuzz(func(t *testing.T, b []byte) {
		e, err := parseEntry(b)
		if err == nil && e.skip == "" && (!oid.MatchString(e.id) || e.size < 0) {
			t.Fatal("مدخل غير صالح")
		}
	})
}

func BenchmarkHistory(b *testing.B) {
	p := create(b)
	for i := range 10 {
		p.write("a", fmt.Sprint(i)+strings.Repeat("ordinary data\n", 10000))
		p.commit()
	}
	e := detectors.Default()
	b.SetBytes(1400010)
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if r := Scan(context.Background(), p.root, e, Defaults()); !r.Complete || r.Commits != 10 {
			b.Fatal("فحص غير مكتمل")
		}
	}
}

func TestMissingPromisor(t *testing.T) {
	p := create(t)
	p.write("a", "password="+secret)
	p.commit()
	// حتى وجود مستودع محلي متاح للنقل لا يجيز جلب كائن مفقود.
	origin := filepath.Join(t.TempDir(), "source")
	p.git("clone", "--bare", "--no-local", p.root, origin)
	p.git("config", "remote.origin.url", filepath.ToSlash(origin))
	p.git("config", "remote.origin.promisor", "true")
	id := p.git("rev-parse", "HEAD:a")
	path := filepath.Join(p.root, ".git", "objects", id[:2], id[2:])
	if os.Remove(path) != nil {
		t.Fatal("تعذّر إعداد كائن مفقود")
	}
	if s := p.scan(Defaults()); s.Complete {
		t.Fatal("لم يُرصد النقص")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("جُلب كائن مفقود")
	}
}

func TestMetadataLink(t *testing.T) {
	p := create(t)
	if os.Symlink(t.TempDir(), filepath.Join(p.root, ".git", "objects", "ab")) != nil {
		t.Fatal("إعداد رابط")
	}
	if s := p.scan(Defaults()); s.Complete || s.Errors["repository"] == 0 {
		t.Fatal("رابط في المخزن")
	}
}

func TestCoverageAndBatching(t *testing.T) {
	p := create(t)
	for i := range 18 {
		p.write(fmt.Sprint(i), fmt.Sprintf("password=synthetic-canary-%d", i))
	}
	p.write("limited", strings.Repeat("password=synthetic-duplicate ", 70))
	p.commit()
	o := Defaults()
	a := p.scan(o)
	o.Workers = 8
	b := p.scan(o)
	if a.Complete || a.Errors["coverage"] != 1 || len(a.Findings) != 19 || !reflect.DeepEqual(a.Findings, b.Findings) {
		t.Fatal("حد التغطية أو الترتيب")
	}
	o.MaxFindings = 9
	if s := p.scan(o); s.Complete || len(s.Findings) != 9 || s.Errors["findings"] == 0 {
		t.Fatal("تجاوز حد الدفعات")
	}
}

func TestMergeOrdering(t *testing.T) {
	p := create(t)
	p.write("a", "ordinary")
	p.commit()
	p.git("checkout", "-qb", "side")
	p.write("a", "password="+secret)
	side := p.commit()
	p.git("checkout", "base")
	p.write("b", "ordinary")
	p.commit()
	p.git("merge", "--no-ff", "side", "-m", "merge")
	head := p.git("rev-parse", "HEAD")
	o := Defaults()
	o.All = true
	o.Workers = 1
	first := p.scan(o)
	p.git("pack-refs", "--all")
	o.Workers = 8
	second := p.scan(o)
	if !first.Complete || !second.Complete || len(first.Findings) != 2 || !reflect.DeepEqual(first.Findings, second.Findings) {
		t.Fatal("عدم ثبات نتائج المراجع متساوية الزمن")
	}
	hits := map[string]int{}
	for _, f := range first.Findings {
		hits[f.Commit]++
	}
	if hits[side] != 1 || hits[head] != 1 {
		t.Fatal("نسبة النتيجة إلى التزام خاطئ")
	}
}
