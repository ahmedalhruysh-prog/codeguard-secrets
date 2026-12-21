package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/ahmedalhruysh-prog/codeguard-secrets/detectors"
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
