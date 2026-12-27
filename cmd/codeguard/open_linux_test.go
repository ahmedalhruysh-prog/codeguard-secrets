package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/ahmedalhruysh-prog/codeguard-secrets/detectors"
	"github.com/ahmedalhruysh-prog/codeguard-secrets/discovery"
	"github.com/ahmedalhruysh-prog/codeguard-secrets/scan"
)

func TestFilePolicy(t *testing.T) {
	t.Chdir(t.TempDir())
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal("تعذر تجهيز اختبار الملفات")
		}
	}
	check(os.Mkdir("src", 0700))
	check(os.WriteFile("src/config", []byte("password=synthetic-canary"), 0600))
	check(os.Symlink("src", "alias"))
	check(os.Symlink("src/config", "link"))
	check(syscall.Mkfifo("pipe", 0600))
	engine := scan.Lines{detectors.Assignment{}}
	for _, name := range []string{"pipe", "alias/config", "link", "../config", "/dev/null", "src/../src/config", "a\nb", "C:\\test", "src//config"} {
		var out, diag bytes.Buffer
		if run([]string{"scan", name}, nil, &out, &diag, engine) != 2 || out.Len() != 0 {
			t.Fatal("قُبل مسار محظور")
		}
	}
	for _, show := range []bool{true, false} {
		var out, diag bytes.Buffer
		args := []string{"scan"}
		if show {
			args = append(args, "--include-path")
		}
		if run(append(args, "./src/config"), nil, &out, &diag, engine) != 1 || strings.Contains(out.String(), "src/config") != show || strings.Contains(out.String()+diag.String(), "synthetic-canary") {
			t.Fatal("خطأ في حماية المسار أو القيمة")
		}
	}
	if f, err := openRegular("src"); err == nil {
		f.Close()
		t.Fatal("قُبل مجلد كملف عادي")
	}
	t.Chdir("/dev")
	if file, err := openRegular("null"); err == nil {
		file.Close()
		t.Fatal("قُبل جهاز")
	}
}

func TestSensitivePath(t *testing.T) {
	t.Chdir(t.TempDir())
	const marker = "SYNTHETIC_PRIVATE_TOKEN_8371"
	const data = "password=synthetic-canary"
	engine := scan.Lines{detectors.Assignment{}}
	var expected, explanation bytes.Buffer
	if run([]string{"scan", "--explain"}, strings.NewReader(data), &expected, &explanation, engine) != 1 {
		t.Fatal("تعذّر إنشاء التقرير المرجعي")
	}
	for _, name := range []string{"src/" + marker + ".go", "src/" + marker + "/config.json", marker + "/src/main.go", "src/pin1234", "src/.env"} {
		if os.MkdirAll(filepath.Dir(name), 0700) != nil || os.WriteFile(name, []byte(data), 0600) != nil {
			t.Fatal("تعذّر إعداد اختبار حجب المسار")
		}
		var out, diag bytes.Buffer
		code := run([]string{"scan", "--include-path", "--explain", name}, nil, &out, &diag, engine)
		if code != 1 || !bytes.Equal(out.Bytes(), expected.Bytes()) || !bytes.Equal(diag.Bytes(), explanation.Bytes()) {
			t.Fatal("أثّر اسم محجوب في التقرير أو البصمة أو الشرح")
		}
	}
	for _, name := range []string{marker + "/missing", "../" + marker, "password=" + marker} {
		var out, diag bytes.Buffer
		if run([]string{"scan", "--include-path", name}, nil, &out, &diag, engine) != 2 || out.Len() != 0 || strings.Contains(diag.String(), marker) {
			t.Fatal("تسرّب اسم حساس عند فشل فتح الملف")
		}
	}
}

func TestDirectoryCLI(t *testing.T) {
	t.Chdir(t.TempDir())
	if os.Mkdir("src", 0755) != nil || os.WriteFile("src/.env", []byte("password=synthetic-canary"), 0600) != nil {
		t.Fatal("إعداد الاختبار")
	}
	for _, args := range [][]string{{"."}, {"./src"}, {"--workers", "4", "."}, {"--max-file-size", "10MB", "."}, {"--include-path", "."}, {"--explain", "."}} {
		var out, diag bytes.Buffer
		code := run(append([]string{"scan"}, args...), nil, &out, &diag, scan.Lines{detectors.Assignment{}})
		if code != 1 || !strings.Contains(out.String(), `"secrets":1`) || strings.Contains(out.String()+diag.String(), "synthetic-canary") {
			t.Fatal("تقرير المجلد غير صحيح")
		}
	}
	for _, args := range [][]string{{"--workers", "0", "."}, {"--max-file-size", "999999999999GB", "."}, {"--include", "[", "."}, {"--max-depth", "-1", "."}} {
		var out, diag bytes.Buffer
		if run(append([]string{"scan"}, args...), nil, &out, &diag, scan.Lines{detectors.Assignment{}}) != 2 || out.Len() != 0 {
			t.Fatal("قُبل خيار غير صالح")
		}
	}
}

// يُحدِث الاختبار الكتابة بين قراءتين فعليتين دون سباق توقيت مع عامل الفحص.
type modifyingEngine struct {
	update func()
}

func (m modifyingEngine) ScanSource(r io.Reader, path string) (scan.Report, error) {
	first := make([]byte, 1)
	if _, err := io.ReadFull(r, first); err != nil {
		return scan.Report{}, err
	}
	m.update()
	return (scan.Lines{detectors.Assignment{}}).ScanSource(io.MultiReader(bytes.NewReader(first), r), path)
}

func TestConcurrentChange(t *testing.T) {
	for _, target := range []string{"ملف الإعدادات.py", "."} {
		for _, mode := range []string{"growth", "shrink", "rewrite"} {
			t.Run(mode, func(t *testing.T) {
				t.Chdir(t.TempDir())
				const file = "ملف الإعدادات.py"
				const original = "password=synthetic-canary"
				if os.WriteFile(file, []byte(original), 0600) != nil {
					t.Fatal("تجهيز عينة")
				}
				info, err := os.Stat(file)
				if err != nil {
					t.Fatal("تجهيز بيانات الملف")
				}
				var writeErr error
				engine := modifyingEngine{update: func() {
					data := original
					switch mode {
					case "growth":
						data += "more"
					case "shrink":
						data = "short"
					case "rewrite":
						time.Sleep(20 * time.Millisecond)
						data = strings.Replace(original, "canary", "sample", 1)
					}
					writeErr = os.WriteFile(file, []byte(data), 0600)
					if writeErr == nil && mode == "rewrite" {
						writeErr = os.Chtimes(file, info.ModTime(), info.ModTime())
					}
				}}
				var out, diag bytes.Buffer
				code := run([]string{"scan", "--include-path", target}, nil, &out, &diag, engine)
				if code != 2 || writeErr != nil || strings.Contains(out.String()+diag.String(), file) {
					t.Fatal("لم يُرفض التغيير بأمان")
				}
				if target == "." {
					var r discovery.Report
					if json.Unmarshal(out.Bytes(), &r) != nil || r.Complete || r.Errors["changed"] != 1 || len(r.Findings) != 0 {
						t.Fatal("اعتُمد ملف متغيّر")
					}
				} else if out.Len() != 0 {
					t.Fatal("نُشر تقرير ملف غير مستقر")
				}
			})
		}
	}
}

func TestUntrustedProject(t *testing.T) {
	t.Chdir(t.TempDir())
	for name, content := range map[string]string{".codeguardignore": "*\n", ".gitignore": "*\n", "ملف الإعدادات.js": "password=synthetic-canary"} {
		if os.WriteFile(name, []byte(content), 0600) != nil {
			t.Fatal("تعذّر إعداد المشروع")
		}
	}
	for i, args := range [][]string{{"scan", "."}, {"scan", "--no-codeguardignore", "."}, {"scan", "--include-path", "ملف الإعدادات.js"}} {
		var out, diag bytes.Buffer
		code := run(args, nil, &out, &diag, scan.Lines{detectors.Assignment{}})
		if code != min(i, 1) || strings.Contains(out.String(), "الإعدادات") {
			t.Fatal("إخفاق تعطيل الاستبعاد أو حماية الاسم")
		}
	}
}

func TestAdvancedTree(t *testing.T) {
	t.Chdir(t.TempDir())
	plain := "glpat-" + strings.Repeat("h3J7", 5)
	encoded := base64.StdEncoding.EncodeToString([]byte(plain))
	for name, value := range map[string]string{"إعدادات.py": "token=" + plain, "sample.js": "const data = '" + encoded + "'"} {
		if os.WriteFile(name, []byte(value), 0600) != nil {
			t.Fatal("فشل إعداد العينة")
		}
	}
	var out, diag bytes.Buffer
	code := run([]string{"scan", "--explain", "--include-path", "."}, nil, &out, &diag, detectors.Default())
	var r discovery.Report
	if code != 1 || json.Unmarshal(out.Bytes(), &r) != nil || !r.Complete || r.Secrets != 2 || r.Findings[0].File == r.Findings[1].File {
		t.Fatal("إخفاق التكامل")
	}
	for _, hit := range r.Findings {
		if hit.Rule != "gitlab-token" {
			t.Fatal("تصنيف خاطئ")
		}
	}
	for _, v := range []string{plain, encoded, "إعدادات.py"} {
		if strings.Contains(out.String()+diag.String(), v) {
			t.Fatal("تسريب بيانات")
		}
	}
}

func TestLimitedOutputs(t *testing.T) {
	t.Chdir(t.TempDir())
	e := detectors.Default()
	raw := "ghp_" + strings.Repeat("X9p", 12)
	enc := base64.StdEncoding.EncodeToString([]byte(raw))
	for _, extra := range []string{strings.Repeat(" password=synthetic-canary", 80), strings.Repeat(" abcdEFGH12345678", 90)} {
		line := raw + " " + enc + extra
		if os.WriteFile("sensitive-name", []byte(line), 0600) != nil {
			t.Fatal("تجهيز عينة")
		}
		for _, target := range []string{"-", "sensitive-name", "."} {
			var out, diag bytes.Buffer
			code := run([]string{"scan", "--explain", "--include-path", target}, strings.NewReader(line), &out, &diag, e)
			if code != 2 || !strings.Contains(diag.String(), "تغطية جزئية") || !strings.Contains(out.String(), "github-token") {
				t.Fatal("لم يُبلغ عن النقص مع الاحتفاظ بالنتائج")
			}
			for _, s := range []string{raw, enc, "sensitive-name", "synthetic-canary"} {
				if strings.Contains(diag.String()+out.String(), s) {
					t.Fatal("تسرّبت بيانات من المدخل")
				}
			}
			if target == "." {
				var r discovery.Report
				if json.Unmarshal(out.Bytes(), &r) != nil || r.Complete || r.Errors["scan"] != 1 {
					t.Fatal("تقرير جزئي غير صالح")
				}
			}
		}
	}
}

func TestExampleConfigTree(t *testing.T) {
	t.Chdir(t.TempDir())
	token := "ghp_" + strings.Repeat("Ab3", 12)
	encoded := base64.StdEncoding.EncodeToString([]byte(token))
	password := strings.Repeat("Zk4", 6)
	for name, data := range map[string]string{
		".env.example": "example_config=" + token,
		"sample.yaml":  "sample_data: " + encoded,
		"mock.config":  "example_password=" + password,
	} {
		if os.WriteFile(name, []byte(data), 0600) != nil {
			t.Fatal("تعذّر إنشاء ملفات الأمثلة")
		}
	}
	var out, diag bytes.Buffer
	code := run([]string{"scan", "--explain", "."}, nil, &out, &diag, detectors.Default())
	var r discovery.Report
	if code != 1 || json.Unmarshal(out.Bytes(), &r) != nil || !r.Complete || r.Scanned != 3 || r.Secrets != 3 {
		t.Fatal("تغطية ملفات الأمثلة ناقصة")
	}
	counts := map[string]int{}
	for _, f := range r.Findings {
		counts[f.Rule]++
	}
	if counts["github-token"] != 2 || counts["credential-assignment"] != 1 {
		t.Fatal("تغيّر التصنيف داخل ملفات الأمثلة")
	}
	for _, v := range []string{token, encoded, password} {
		if strings.Contains(out.String()+diag.String(), v) {
			t.Fatal("تسريب قيمة من ملفات الأمثلة")
		}
	}
}

func TestParentReplacement(t *testing.T) {
	for _, target := range []string{"src/item", "src"} {
		t.Run(target, func(t *testing.T) {
			t.Chdir(t.TempDir())
			if os.Mkdir("src", 0700) != nil || os.WriteFile("src/item", []byte("password=synthetic-canary"), 0600) != nil {
				t.Fatal("تهيئة العينة")
			}
			var failed bool
			engine := modifyingEngine{update: func() {
				failed = os.Rename("src", "previous") != nil || os.Mkdir("src", 0700) != nil || os.WriteFile("src/item", []byte("ordinary"), 0600) != nil
			}}
			var out, diag bytes.Buffer
			if code := run([]string{"scan", target}, nil, &out, &diag, engine); failed || code != 2 || out.Len() != 0 {
				t.Fatal("قبل الفحص استبدال الدليل الأب")
			}
		})
	}
}
