package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/ahmedalhruysh-prog/codeguard-secrets/findings"
	"github.com/ahmedalhruysh-prog/codeguard-secrets/internal/testutil"
)

func TestReports(t *testing.T) {
	dir := testutil.Parent(t)
	root := filepath.Join(dir, "root")
	store := filepath.Join(dir, "control")
	if os.Mkdir(root, 0700) != nil {
		t.Fatal("المجلد")
	}
	t.Chdir(root)
	if findings.Init(store) != nil {
		t.Fatal("المخزن")
	}
	const marker = "synthetic-private-7398"
	enc := base64.StdEncoding.EncodeToString([]byte("password=" + marker))
	if os.WriteFile("=sensitive-name", []byte("password="+marker+"\n"+enc), 0600) != nil {
		t.Fatal("العينة")
	}
	check := func(want int, args ...string) []byte {
		t.Helper()
		var b, d bytes.Buffer
		if code := reports(args, &b, &d); code != want {
			t.Fatalf("رمز الخروج %d بدلاً من %d", code, want)
		}
		for _, v := range []string{marker, enc, "sensitive-name", dir} {
			if bytes.Contains(b.Bytes(), []byte(v)) || bytes.Contains(d.Bytes(), []byte(v)) {
				t.Fatal("تسريب")
			}
		}
		return b.Bytes()
	}
	for _, format := range []string{"text", "html", "json", "csv", "sarif"} {
		check(1, "report", "generate", "--format", format)
	}
	check(2, "report", "generate", "--max-findings", "1", "--policy", "permissive")
	check(3, "report", "generate", "--config")
	check(3, "report", "generate", "--disabled-rules", "credential-assignment")
	check(0, "report", "generate", "--disabled-rules", "credential-assignment", "--approve-policy")
	check(1, "report", "generate", "--store", store, "--create-baseline")
	check(0, "policy", "evaluate", "--store", store, "--compare")
	check(0, "baseline", "compare", "--store", store, "--format", "text")
	check(0, "config", "init", "--store", store)
	check(3, "config", "init", "--store", store)
	data := []byte(`{"version":"config-1","profile":"permissive","workers":2}`)
	if os.WriteFile(filepath.Join(store, "config.json"), data, 0600) != nil {
		t.Fatal("ملف الإعدادات")
	}
	check(0, "config", "validate", "--store", store)
	check(3, "policy", "evaluate", "--store", store, "--config")
	check(0, "policy", "evaluate", "--store", store, "--config", "--approve-policy")
	check(1, "policy", "evaluate", "--store", store, "--config", "--policy", "strict")
	var c map[string]any
	if json.Unmarshal(check(0, "config", "show", "--store", store, "--workers", "7"), &c) != nil || c["workers"] != float64(7) {
		t.Fatal("أولوية الإعدادات")
	}
}
