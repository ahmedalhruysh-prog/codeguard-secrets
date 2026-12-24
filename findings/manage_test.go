package findings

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
	"sync"
	"testing"

	"github.com/ahmedalhruysh-prog/codeguard-secrets/detectors"
	"github.com/ahmedalhruysh-prog/codeguard-secrets/internal/testutil"
)

const marker = "synthetic-private-7398"

func setup(t *testing.T) (*Store, Options) {
	t.Helper()
	base := testutil.Parent(t)
	project := filepath.Join(base, "project")
	if os.Mkdir(project, 0700) != nil {
		t.Fatal("تعذّر إنشاء المشروع")
	}
	t.Chdir(project)
	name := filepath.Join(base, "state")
	if Init(name) != nil {
		t.Fatal("تعذّر إنشاء المفتاح")
	}
	s, err := Open(name)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s, Options{Mode: "worktree", Workers: 1, MaxFindings: 10000}
}
func put(t *testing.T, path, data string) {
	t.Helper()
	if os.WriteFile(path, []byte(data), 0600) != nil {
		t.Fatal("تعذّرت كتابة العينة")
	}
}
func run(t *testing.T, s *Store, action string, o Options) Report {
	t.Helper()
	r, err := s.Run(t.Context(), action, o)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal(r)
	if bytes.Contains(data, []byte(marker)) {
		t.Fatal("تسريب القيمة")
	}
	return r
}

func TestIdentityAndBaseline(t *testing.T) {
	s, o := setup(t)
	encoded := base64.StdEncoding.EncodeToString([]byte("password=" + marker))
	put(t, "a", "password="+marker+" password="+marker+" password=synthetic-other")
	put(t, "b", "Bearer "+marker+"\n"+encoded)
	r := run(t, s, "create", o)
	if !r.Complete || r.Unique != 2 || r.Occurrences != 5 || len(r.Groups[0].Locations) != 4 {
		t.Fatalf("إخفاق التجميع %d %d", r.Unique, r.Occurrences)
	}
	data, _ := json.Marshal(r)
	if bytes.Contains(data, []byte(encoded)) {
		t.Fatal("تسريب ترميز")
	}
	ids := map[string]bool{}
	for _, g := range r.Groups {
		for _, l := range g.Locations {
			if ids[l.LocationID] {
				t.Fatal("تصادم موضع")
			}
			ids[l.LocationID] = true
		}
	}
	o.Workers = 8
	if !reflect.DeepEqual(r, run(t, s, "scan", o)) {
		t.Fatal("اختلاف ترتيب العمال")
	}
	if os.Rename("a", "renamed") != nil || os.Remove("b") != nil {
		t.Fatal("تهيئة النقل")
	}
	put(t, "renamed", "\npassword="+marker+"\npassword=synthetic-new")
	current := run(t, s, "compare", o)
	if current.Known != 1 || current.New != 1 || current.Active != 2 || current.Groups[0].Locations[0].LocationStatus != "new" || len(current.Unobserved) != 1 || current.Unobserved[0] != r.Groups[1].SecretID || current.Groups[0].SecretID != r.Groups[0].SecretID || current.Groups[0].Locations[0].LocationID == r.Groups[0].Locations[0].LocationID {
		t.Fatal("اختلاف الهوية بعد النقل")
	}
	if _, err := s.Run(t.Context(), "create", o); err == nil {
		t.Fatal("استبدال خط الأساس")
	}
	o.MaxFindings = 1
	partial := run(t, s, "compare", o)
	if partial.Complete || len(partial.Unobserved) > 0 {
		t.Fatal("استنتاج غياب من فحص ناقص")
	}
	o.Mode = "git"
	if _, err := s.Run(t.Context(), "compare", o); err == nil {
		t.Fatal("قبول نطاق مختلف")
	}
}

func TestOverlapAndHeaders(t *testing.T) {
	s, o := setup(t)
	token := "ghp_" + strings.Repeat("aB7", 12)
	put(t, "x", "Bearer "+token+"\n-----BEGIN PRIVATE KEY-----\n-----BEGIN PRIVATE KEY-----")
	r := run(t, s, "scan", o)
	if r.Raw != 4 || r.Unique != 1 || r.Unidentified != 2 || r.Occurrences != 3 || r.Groups[0].Locations[0].Rule != "github-token" {
		t.Fatal("فقدان تصنيف أو دمج ترويسات")
	}
}

func TestExceptions(t *testing.T) {
	s, o := setup(t)
	for _, file := range []string{"a", "b"} {
		put(t, file, "password="+marker)
	}
	put(t, "allowlist.json", "invalid")
	r := run(t, s, "create", o)
	if r.Active != 2 {
		t.Fatal("استثناء غير صريح")
	}
	rule := Exception{Rule: "credential-assignment", Reason: "synthetic", Expires: "2099-01-01"}
	path := filepath.Join(s.root.Name(), "allowlist.json")
	write := func(entries ...Exception) {
		data, _ := json.Marshal(policy{"allowlist-1", r.Scope, entries})
		put(t, path, string(data))
	}
	o.Allowlist = true
	write(rule)
	if _, err := s.Run(t.Context(), "scan", o); err == nil {
		t.Fatal("تعميم غير مخوّل")
	}
	o.RuleWide = true
	if run(t, s, "compare", o).Suppressed != 2 {
		t.Fatal("استثناء القاعدة")
	}
	if run(t, s, "scan", o).Suppressed != 0 {
		t.Fatal("استثناء واسع بلا خط أساس")
	}
	rule.FileToken = r.Groups[0].Locations[0].FileToken
	expired := Exception{Fingerprint: r.Groups[0].SecretID, Reason: "accepted-risk", Expires: "2001-01-01"}
	write(expired, rule)
	x := run(t, s, "compare", o)
	if x.Suppressed != 1 || x.Expired != 1 || x.Active != 0 || x.Occurrences != 2 || x.Groups[0].Locations[0].Exception != 2 {
		t.Fatal("نطاق الملف أو الصلاحية")
	}
	expired.Expires = "2099-01-01"
	write(expired)
	if run(t, s, "scan", o).Suppressed != 2 {
		t.Fatal("استثناء البصمة")
	}
	for _, v := range []string{`{"entries":[],"entries":[]}`, `{"Rule":"*"}`, `{"version":"allowlist-1","scope":"x","entries":[{}]}`, strings.Repeat("a", 262145)} {
		put(t, path, v)
		if _, err := s.Run(t.Context(), "scan", o); err == nil {
			t.Fatal("قبول سياسة غير صالحة")
		}
	}
}

func TestDamagedStore(t *testing.T) {
	s, o := setup(t)
	put(t, "a", "password="+marker+"\npassword=synthetic-alt")
	o.MaxFindings = 1
	if run(t, s, "create", o).Complete {
		t.Fatal("تغطية خاطئة")
	}
	if _, err := s.Load(); err == nil {
		t.Fatal("حفظ فحص ناقص")
	}
	o.MaxFindings = 5
	run(t, s, "create", o)
	path := filepath.Join(s.root.Name(), "baseline.json")
	data, err := os.ReadFile(path)
	if err != nil || bytes.Contains(data, []byte(marker)) {
		t.Fatal("تسريب في خط الأساس")
	}
	if _, err = s.Load(); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{string(data) + "{}", strings.Replace(string(data), "baseline-2", "baseline-3", 1), strings.Replace(string(data), "{", `{"version":"baseline-1",`, 1), strings.Repeat(" ", 2<<20+1), `{"version":null}`} {
		put(t, path, bad)
		if _, err := s.Load(); err == nil {
			t.Fatal("قبول ملف تالف")
		}
	}
	put(t, path, string(data))
	alt := filepath.Join(testutil.Parent(t), "other")
	if Init(alt) != nil {
		t.Fatal("تهيئة مفتاح بديل")
	}
	other, err := Open(alt)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	put(t, filepath.Join(alt, "baseline.json"), string(data))
	if _, err := other.Load(); err == nil {
		t.Fatal("قبول مفتاح مختلف")
	}
	if os.Link(path, filepath.Join(t.TempDir(), "copy")) != nil {
		t.Fatal("تهيئة رابط صلب")
	}
	if _, err := s.Load(); err == nil {
		t.Fatal("قبول رابط صلب")
	}
	if Init(filepath.Join(mustRoot(t), "internal")) == nil {
		t.Fatal("مخزن داخل المشروع")
	}
	if _, err := Open(s.root.Name() + string(os.PathSeparator) + ".."); err == nil {
		t.Fatal("تجاوز مسار")
	}
}
func mustRoot(t *testing.T) string {
	p, err := os.Getwd()
	if err != nil {
		t.Fatal("دليل العمل")
	}
	return p
}

func TestHistory(t *testing.T) {
	s, o := setup(t)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	git := func(args ...string) {
		cmd := exec.Command("git", append([]string{"-c", "gc.auto=0", "-c", "maintenance.auto=false", "-c", "user.name=synthetic", "-c", "user.email=test@example.invalid"}, args...)...)
		if cmd.Run() != nil {
			t.Fatal("تهيئة Git")
		}
	}
	git("init", "-q")
	put(t, "a", "password="+marker)
	git("add", ".")
	git("commit", "-qm", "first")
	git("mv", "a", "b")
	git("commit", "-qm", "second")
	o.Mode = "both"
	r := run(t, s, "scan", o)
	if !r.Complete || r.Occurrences != 3 || r.Unique != 1 || r.Groups[0].Presence != "current" {
		t.Fatalf("التجميع التاريخي %v", r.Errors)
	}
	o.Workers = 4
	if !reflect.DeepEqual(r, run(t, s, "scan", o)) {
		t.Fatal("نتائج تاريخية غير حتمية")
	}
	run(t, s, "create", o)
	if r := run(t, s, "compare", o); !r.AbsenceEvaluated || r.Active != 0 {
		t.Fatal("عدم ثبات مقارنة السجل")
	}
	git("rm", "b")
	git("commit", "-qm", "third")
	if got := run(t, s, "compare", o); got.AbsenceEvaluated || got.Active != 0 || got.Occurrences != 2 {
		t.Fatal("تغير التغطية أو فقدان موضع عند انتقال الرأس إلى السجل")
	}
	r = run(t, s, "scan", o)
	if !r.Complete || r.Groups[0].Presence != "historical" || r.Occurrences != 2 {
		t.Fatal("الأثر التاريخي")
	}
	o.MaxFindings = 1
	if x := run(t, s, "scan", o); x.Complete || x.Groups[0].Presence != "unknown" {
		t.Fatal("استنتاج تاريخي بلا أدلة")
	}
}

func TestConcurrentReads(t *testing.T) {
	s, o := setup(t)
	put(t, "a", "password="+marker)
	run(t, s, "create", o)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			r, err := s.Run(context.Background(), "compare", o)
			if err != nil || r.Known != 1 {
				t.Error("تزامن المقارنة")
			}
		})
	}
	wg.Wait()
}

func FuzzPolicy(f *testing.F) {
	f.Add([]byte(`{"version":"allowlist-1","entries":[]}`))
	f.Add([]byte(`{"version":"a","version":"b"}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 256<<10 {
			return
		}
		var p policy
		if strict(data, &p) == nil && !json.Valid(data) {
			t.Fatal("قبول ترميز غير صالح")
		}
	})
}

func BenchmarkGroup(b *testing.B) {
	s := &Store{}
	engine := detectors.Managed(derive(s.key, "secret", nil))
	r, err := engine.ScanSource(strings.NewReader(strings.Repeat("password="+marker+"\n", 100)), "")
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		c := collector{Report: &Report{}, store: s, seen: map[string]int{}}
		for i, f := range r.Findings {
			c.add(f, "worktree", "", fmt.Sprint(i), i+1)
		}
		if c.Unique != 1 || c.Occurrences != 100 {
			b.Fatal("تجميع")
		}
	}
}

func TestPolicyBoundaries(t *testing.T) {
	s, o := setup(t)
	put(t, "a", "password="+marker+"\npassword="+marker)
	r := run(t, s, "scan", o)
	g := r.Groups[0]
	x := Exception{Fingerprint: g.SecretID, LocationID: g.Locations[1].LocationID, Reason: "accepted-risk", Expires: "2099-01-01"}
	update := func() {
		data, _ := json.Marshal(policy{"allowlist-1", r.Scope, []Exception{x}})
		put(t, filepath.Join(s.root.Name(), "allowlist.json"), string(data))
	}
	update()
	o.Allowlist = true
	if got := run(t, s, "scan", o); got.Suppressed != 1 || got.Active != 1 || got.Groups[0].Locations[1].Exception != 1 {
		t.Fatal("اتساع استثناء الموضع")
	}
	x.Fingerprint = ""
	update()
	if _, err := s.Run(t.Context(), "scan", o); err == nil {
		t.Fatal("موضع بلا بصمة")
	}
}

func TestLinkAndEmpty(t *testing.T) {
	s, o := setup(t)
	r := run(t, s, "create", o)
	if !r.Complete || r.Unique != 0 {
		t.Fatal("إنشاء خط فارغ")
	}
	put(t, "new", "password="+marker)
	if run(t, s, "compare", o).New != 1 {
		t.Fatal("المقارنة بخط فارغ")
	}
	name := filepath.Join(s.root.Name(), "baseline.json")
	if os.Rename(name, name+".old") != nil || os.Symlink(name+".old", name) != nil {
		t.Fatal("تعذّر إنشاء رابط للاختبار")
	}
	if _, err := s.Load(); err == nil {
		t.Fatal("قراءة رابط")
	}
	if _, err := s.Run(t.Context(), "create", o); err == nil {
		t.Fatal("كتابة عبر رابط")
	}
}

func TestTamper(t *testing.T) {
	s, o := setup(t)
	put(t, "a", "password="+marker)
	run(t, s, "create", o)
	b, err := s.Load()
	if err != nil {
		t.Fatal(err)
	}
	b.IDs[0] = strings.Repeat("0", 64)
	data, _ := json.Marshal(b)
	put(t, filepath.Join(s.root.Name(), "baseline.json"), string(data))
	if _, err := s.Load(); err == nil {
		t.Fatal("قبول تعديل غير موثق")
	}
}

func TestBroadReview(t *testing.T) {
	s, o := setup(t)
	put(t, "a", "password="+marker)
	r := run(t, s, "create", o)
	x := Exception{Rule: "credential-assignment", Reason: "synthetic", Expires: "2099-01-01"}
	put(t, "a", "password="+marker+"\npassword=synthetic-other\npassword="+marker)
	o.Allowlist = true
	for _, file := range []string{"", r.Groups[0].Locations[0].FileToken} {
		x.FileToken = file
		data, _ := json.Marshal(policy{"allowlist-1", r.Scope, []Exception{x}})
		put(t, filepath.Join(s.root.Name(), "allowlist.json"), string(data))
		o.RuleWide = false
		if _, err := s.Run(t.Context(), "compare", o); err == nil {
			t.Error("قبول استثناء واسع بلا تفويض")
		}
		o.RuleWide = true
		if got := run(t, s, "compare", o); got.Active != 2 || got.Suppressed != 1 || got.New != 1 {
			t.Errorf("إخفاء نتائج للمراجعة %d %d", got.Active, got.Suppressed)
		}
	}
}
func TestExcludedCoverage(t *testing.T) {
	s, o := setup(t)
	put(t, "a", "password="+marker)
	run(t, s, "create", o)
	put(t, "a", "\x00binary")
	if len(run(t, s, "compare", o).Unobserved) != 0 {
		t.Fatal("استنتاج غياب عند الاستبعاد")
	}
}
func TestKeyChange(t *testing.T) {
	s, o := setup(t)
	put(t, filepath.Join(s.root.Name(), "key"), strings.Repeat("X", 32))
	if _, err := s.Run(t.Context(), "scan", o); err == nil {
		t.Fatal("لم يظهر تغيير المفتاح")
	}
}

func TestBaselineRevision(t *testing.T) {
	s, o := setup(t)
	put(t, "a", "password="+marker)
	run(t, s, "create", o)
	b, e := s.Load()
	if e != nil {
		t.Fatal(e)
	}
	o.ExpectedMAC = b.MAC
	if !run(t, s, "compare", o).AbsenceEvaluated {
		t.Fatal("رفض مقارنة مكافئة")
	}
	put(t, "a", "ordinary")
	o.MaxFindings--
	if r := run(t, s, "compare", o); r.AbsenceEvaluated || len(r.Unobserved) > 0 {
		t.Fatal("تغير حدود السياسة")
	}
	o.MaxFindings++
	replace := func() {
		b.MAC = s.sign(b)
		data, _ := json.Marshal(b)
		put(t, filepath.Join(s.root.Name(), "baseline.json"), string(data))
	}
	b.Coverage = strings.Repeat("1", 64)
	replace()
	if _, e = s.Run(t.Context(), "compare", o); e == nil {
		t.Fatal("قبول نسخة أخرى مع تثبيت الوسم")
	}
	o.ExpectedMAC = ""
	if r := run(t, s, "compare", o); r.AbsenceEvaluated || len(r.Unobserved) > 0 {
		t.Fatal("قبول تغطية مختلفة")
	}
	b.Version = "baseline-1"
	b.Bindings = nil
	b.Coverage = ""
	replace()
	put(t, "a", "password="+marker)
	if r := run(t, s, "compare", o); r.AbsenceEvaluated || r.Known != 1 || r.Active != 1 {
		t.Fatal("ثقة زائدة بخط قديم")
	}
}

func TestLocationBinding(t *testing.T) {
	s, o := setup(t)
	put(t, "a", "password="+marker)
	put(t, "b", "password=synthetic-alt")
	r := run(t, s, "create", o)
	put(t, "b", "password="+marker)
	put(t, "a", "password=synthetic-alt")
	x := run(t, s, "compare", o)
	if x.Known != 2 || x.Active != 2 || x.Groups[0].Locations[0].LocationID != r.Groups[0].Locations[0].LocationID {
		t.Fatal("قبول تبديل هويتين بين موضعين معتمدين")
	}
	put(t, "a", "password=synthetic-fresh")
	if x := run(t, s, "compare", o); x.New != 1 || x.Active != 2 {
		t.Fatal("إخفاء سر جديد مكان سر سابق")
	}
}
