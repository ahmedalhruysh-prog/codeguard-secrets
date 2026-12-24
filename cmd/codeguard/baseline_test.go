package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/ahmedalhruysh-prog/codeguard-secrets/internal/testutil"
)

func TestBaselineCLI(t *testing.T) {
	root := testutil.Parent(t)
	work := filepath.Join(root, "work")
	if os.Mkdir(work, 0700) != nil {
		t.Fatal("إنشاء المجلد")
	}
	t.Chdir(work)
	const marker = "synthetic-cli-canary"
	if os.WriteFile("secret-name", []byte("password="+marker), 0600) != nil {
		t.Fatal("إنشاء ملف اصطناعي")
	}
	for i, tc := range []struct {
		action string
		extra  []string
		code   int
	}{
		{"init", nil, 0}, {"init", nil, 2}, {"validate", nil, 2}, {"scan", nil, 1}, {"create", nil, 1},
		{"validate", nil, 0}, {"show", nil, 0}, {"compare", nil, 0}, {"create", nil, 2},
		{"compare", []string{"--allowlist"}, 2}, {"scan", []string{"--allow-rule-wide"}, 2},
		{"scan", []string{"--workers", "0"}, 2}, {"scan", []string{".."}, 2},
		{"scan", []string{"--mode", marker}, 2}, {"scan", []string{"--" + marker}, 2},
		{"create", []string{"--allowlist"}, 2}, {"bad", nil, 2},
	} {
		var out, diag bytes.Buffer
		args := append([]string{tc.action, "--store", filepath.Join(root, "store")}, tc.extra...)
		got := baseline(args, &out, &diag)
		if got != tc.code {
			t.Fatalf("الحالة %d أعادت %d", i, got)
		}
		for _, v := range []string{marker, "secret-name", root} {
			if bytes.Contains(out.Bytes(), []byte(v)) || bytes.Contains(diag.Bytes(), []byte(v)) {
				t.Fatal("تسريب في الواجهة")
			}
		}
	}
}
