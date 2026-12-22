package discovery

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/ahmedalhruysh-prog/codeguard-secrets/detectors"
	"github.com/ahmedalhruysh-prog/codeguard-secrets/scan"
)

const positive = "password=synthetic-canary\n"

func put(t testing.TB, name, data string) {
	t.Helper()
	if os.MkdirAll(filepath.Dir(name), 0700) != nil || os.WriteFile(name, []byte(data), 0600) != nil {
		t.Fatal("تعذّر إنشاء عينة الاختبار")
	}
}

func execute(t testing.TB, ctx context.Context, o Options) Report {
	t.Helper()
	f, err := Open(".")
	if err != nil {
		t.Fatal("تعذّر فتح المجلد")
	}
	defer f.Close()
	report, err := Scan(ctx, f, scan.Lines{detectors.Assignment{}}, o)
	if err != nil || report.Scanned+report.Excluded != report.Discovered || report.Read > o.MaxTotal || report.Secrets != len(report.Findings) {
		t.Fatal("إحصاءات غير متسقة")
	}
	report.Duration = 0
	return report
}

func TestDiscovery(t *testing.T) {
	t.Chdir(t.TempDir())
	put(t, ".env", positive)
	put(t, ".gitignore", ".env\n")
	put(t, ".codeguardignore", "**/*.log\n!important.log\n")
	put(t, "src/.gitignore", "private\n")
	put(t, "src/private", positive)
	put(t, "src/main.go", "hello\n"+positive)
	put(t, "src/important.log", positive)
	put(t, "src/other.log", positive)
	put(t, "synthetic-canary/.env", positive)
	put(t, "bin", positive+strings.Repeat("a", 40000)+"\x00")
	put(t, ".git/objects/data", positive)
	o := Defaults()
	o.IncludePath = true
	ctx := context.Background()
	r := execute(t, ctx, o)
	if !r.Complete || r.Secrets != 5 || r.Reasons["ignored"] != 1 || r.Reasons["binary"] != 1 {
		t.Fatal("خطأ في الفحص التكراري")
	}
	data, _ := json.Marshal(r)
	if strings.Contains(string(data), "synthetic-canary") || !strings.Contains(string(data), "src/main.go") {
		t.Fatal("سياسة المسارات")
	}
	o.Workers = 1
	if !reflect.DeepEqual(r, execute(t, ctx, o)) {
		t.Fatal("تغيّر ترتيب النتائج")
	}
	o.GitIgnore = true
	if execute(t, ctx, o).Secrets != 2 {
		t.Fatal("تجاهل متداخل")
	}
	o.Include = []string{"**/*.go", "*.log"}
	o.Exclude = []string{"important.log"}
	if execute(t, ctx, o).Secrets != 1 {
		t.Fatal("تصفية خاطئة")
	}
}

func TestSafety(t *testing.T) {
	t.Chdir(t.TempDir())
	put(t, "file", positive)
	put(t, "denied", positive)
	if os.Link("file", "alias") != nil || os.Symlink("file", "sym") != nil || os.Symlink(".", "loop") != nil || syscall.Mkfifo("pipe", 0600) != nil || os.Chmod("denied", 0) != nil {
		t.Fatal("تجهيز اختبار الأمان")
	}
	r := execute(t, context.Background(), Defaults())
	if r.Complete || r.Reasons["special"] != 1 || r.Reasons["hardlink"] != 2 || r.Reasons["symlink"] != 2 {
		t.Fatal("لم تُرفض المدخلات الخاصة")
	}
	if os.Geteuid() != 0 && r.Errors["access"] != 1 {
		t.Fatal("لم يعالج رفض الصلاحيات")
	}
	for _, p := range []string{"../file", "/etc/passwd", "loop/file", "pipe", "alias"} {
		if f, err := Open(p); err == nil {
			f.Close()
			t.Fatal("قُبل مسار محظور")
		}
	}
	root, _ := os.Open(".")
	defer root.Close()
	if f, reason := child(root, "denied", "different"); reason != "mount" {
		if f != nil {
			f.Close()
		}
		t.Fatal("اختلاف التركيب")
	}
}

func TestLimits(t *testing.T) {
	t.Chdir(t.TempDir())
	put(t, "a", positive)
	put(t, "b", positive)
	put(t, "src/c", positive)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if execute(t, ctx, Defaults()).Complete {
		t.Fatal("لم يلغ الفحص")
	}
	for _, key := range []string{"files", "size", "total", "depth"} {
		o := Defaults()
		switch key {
		case "files":
			o.MaxFiles = 1
		case "size":
			o.MaxFile = 1
		case "total":
			o.MaxTotal = int64(len(positive))
		case "depth":
			o.MaxDepth = 0
		}
		r := execute(t, context.Background(), o)
		if r.Complete || r.Errors[key] == 0 {
			t.Fatal("لم يُطبّق الحد")
		}
	}
}

func many(t testing.TB) {
	t.Chdir(t.TempDir())
	for i := range 1024 {
		put(t, fmt.Sprintf("src/%04d", i), positive)
	}
}

func TestLargeDirectory(t *testing.T) {
	many(t)
	if r := execute(t, context.Background(), Defaults()); r.Scanned != 1024 || r.Secrets != 1024 || !r.Complete {
		t.Fatal("فحص ناقص")
	}
}

func BenchmarkDirectory(b *testing.B) {
	many(b)
	b.ReportAllocs()
	for b.Loop() {
		if execute(b, context.Background(), Defaults()).Scanned != 1024 {
			b.Fatal("فحص ناقص")
		}
	}
}

func FuzzPatterns(f *testing.F) {
	f.Add("**/*.env", "src/.env")
	f.Add("!/file", "file")
	f.Fuzz(func(t *testing.T, p, n string) {
		if len(n) > 512 || len(p) > 256 {
			return
		}
		if r, ok := parseRule("", p); ok {
			if r.matches(n, false) && r.dir {
				t.Fatal("طابق نمط مجلد ملفاً")
			}
		}
	})
}

func TestPinnedFile(t *testing.T) {
	t.Chdir(t.TempDir())
	put(t, "original", "clean")
	put(t, "replacement", positive)
	f, err := Open("original")
	if err != nil {
		t.Fatal("تعذّر تثبيت الملف")
	}
	defer f.Close()
	if os.Rename("original", "saved") != nil || os.Symlink("replacement", "original") != nil {
		t.Fatal("تعذر تجهيز تبديل المسار")
	}
	buf := make([]byte, 5)
	if _, err = f.Read(buf); err != nil || string(buf) != "clean" {
		t.Fatal("تبدّلت هوية الملف أثناء القراءة")
	}
}

func TestPartialScan(t *testing.T) {
	t.Chdir(t.TempDir())
	put(t, ".codeguardignore", "[\n")
	put(t, "long", strings.Repeat("a", scan.MaxLine+1))
	put(t, "short", positive)
	r := execute(t, context.Background(), Defaults())
	if r.Complete || r.Errors["config"] != 1 || r.Errors["scan"] != 1 || r.Secrets != 1 {
		t.Fatal("لم يُحفظ الجزء السليم من التقرير")
	}
}

func TestPrivateFileIndex(t *testing.T) {
	t.Chdir(t.TempDir())
	paths := []string{"خدمة بايثون/إعدادات التطبيق.py", "日本語/main file.go", "web app/файл.js", "مجلد/.env"}
	for i, path := range paths {
		put(t, path, strings.Repeat("\n", i)+positive+positive)
	}
	for _, workers := range []int{1, 4, 32} {
		ids := map[int]string{}
		o := Defaults()
		o.Workers = workers
		o.IncludePath = true
		o.OnFile = func(id int, path string) {
			if _, ok := ids[id]; ok {
				t.Fatal("تكرر معرّف ملف")
			}
			ids[id] = path
		}
		r := execute(t, context.Background(), o)
		if len(ids) != len(paths) || r.Secrets != 2*len(paths) || !r.Complete {
			t.Fatal("فقد الربط بالملفات")
		}
		seen := map[string]int{}
		for _, hit := range r.Findings {
			name, exists := ids[hit.File]
			i := slices.Index(paths, name)
			if !exists || i < 0 || hit.Line != i+1+seen[name] || hit.Path != nil {
				t.Fatal("ربط خاطئ أو كشف مسار")
			}
			seen[name]++
		}
		if len(seen) != len(paths) {
			t.Fatal("لم تتميز الملفات")
		}
	}
}

func TestGlobalLimit(t *testing.T) {
	t.Chdir(t.TempDir())
	put(t, "a", strings.Repeat(positive, 6000))
	put(t, "b", strings.Repeat(positive, 6000))
	put(t, "c", strings.Repeat(positive, 12000))
	var baseline Report
	for _, n := range []int{1, 4, 32} {
		o := Defaults()
		o.Workers = n
		r := execute(t, context.Background(), o)
		if r.Complete || r.Errors["findings"] == 0 || r.Secrets != scan.MaxFindings || r.Findings[9999].Line != 4000 || r.Findings[9999].File != 2 {
			t.Fatal("إخفاق الحد الإجمالي")
		}
		if n == 1 {
			baseline = r
		} else if !reflect.DeepEqual(r, baseline) {
			t.Fatal("تأثرت النتائج بالتوازي")
		}
	}
	o := Defaults()
	o.MaxFindings = 6000
	o.Include = []string{"a"}
	if r := execute(t, context.Background(), o); !r.Complete || r.Secrets != 6000 {
		t.Fatal("فحص غير مكتمل عند مساواة الحد")
	}
	o.Include = []string{"c"}
	if r := execute(t, context.Background(), o); r.Complete || r.Secrets != 6000 {
		t.Fatal("فُقدت نتائج الملف الكثيف")
	}
}
