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

func TestReportsPolicyBoundaries(t *testing.T) {
	root := testutil.Parent(t)
	project := filepath.Join(root, "work")
	if os.Mkdir(project, 0700) != nil {
		t.Fatal("تعذر إعداد المشروع")
	}
	t.Chdir(project)
	store := filepath.Join(root, "state")
	if findings.Init(store) != nil {
		t.Fatal("تعذر إعداد المخزن")
	}
	control := filepath.Join(store, "config.json")
	if os.WriteFile(control, []byte(`{"version":"config-1","disabledRules":["credential-assignment"]}`), 0600) != nil || os.WriteFile("file", []byte("password=synthetic-test-998"), 0600) != nil {
		t.Fatal("تعذر إعداد العينة")
	}
	check := func(want int, args ...string) {
		t.Helper()
		var out, diag bytes.Buffer
		if got := reports(args, &out, &diag); got != want || want == 3 && out.Len() != 0 {
			t.Errorf("الرمز المتوقع %d والفعلي %d", want, got)
		}
	}
	check(3, "policy", "evaluate", "--policy", "strict", "--policy=permissive")
	check(3, "policy", "evaluate", "--store", store, "--config", "--config=false")
	check(3, "policy", "evaluate", "--store", store, "--config")
	check(1, "policy", "evaluate", "--store", store, "--config", "--disabled-rules=")
	if os.WriteFile(control, []byte(`{"version":"config-1","workers":0}`), 0600) != nil {
		t.Fatal("تغيير الإعدادات")
	}
	check(3, "policy", "validate", "--store", store)
	check(3, "policy", "evaluate", "--store", store, "--config", "--workers", "1")
	if os.WriteFile(control, []byte(`{"version":"config-1"}`), 0600) != nil || os.Link(control, filepath.Join(root, "link")) != nil {
		t.Fatal("تعذر إعداد الرابط")
	}
	check(3, "config", "validate", "--store", store)
}

func TestConfidenceViewRetainsEvidence(t *testing.T) {
	t.Chdir(t.TempDir())
	v := "aZ7tRx2nVE0mLP6Qk9dW4Yj8Fc3bU5HgSi1o"
	if err := os.WriteFile("sample.txt", []byte("object_id="+v+"\njob_id="+v+"\npublic label bearer abc123456"), 0600); err != nil {
		t.Fatal("تعذر إنشاء العينة")
	}
	for _, level := range []string{"low", "medium", "high"} {
		var out, diag bytes.Buffer
		args := []string{"report", "generate", "--format", "json", "--policy", "custom", "--min-severity", "low", "--min-confidence", level}
		code := reports(args, &out, &diag)
		var doc struct {
			Summary struct {
				Decision struct {
					Reason     string
					Violations int
				}
			}
			Rows []struct{ Confidence string }
		}
		if json.Unmarshal(out.Bytes(), &doc) != nil || len(doc.Rows) != 3 || bytes.Contains(out.Bytes(), []byte(v)) || bytes.Contains(diag.Bytes(), []byte(v)) {
			t.Fatal("فقدان مواضع أو تسريب")
		}
		for _, r := range doc.Rows {
			if r.Confidence != "low" {
				t.Fatal("ثقة غير صحيحة")
			}
		}
		d := doc.Summary.Decision
		if level == "low" {
			if code != 1 || d.Violations != 3 {
				t.Fatal("فقدان مخالفة")
			}
		} else if code != 0 || d.Violations != 0 || !bytes.Contains([]byte(d.Reason), []byte("دون عتبات السياسة 3")) {
			t.Fatal("تصفية صامتة")
		}
	}
}
