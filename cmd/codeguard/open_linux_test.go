package main

import (
	"bytes"
	"os"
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
	for _, name := range []string{"pipe", "src", "alias/config", "link", "../config", "/dev/null", "src/../src/config", "a\nb", "C:\\test", "src//config"} {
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
	t.Chdir("/dev")
	if file, err := openRegular("null"); err == nil {
		file.Close()
		t.Fatal("قُبل جهاز")
	}
}
