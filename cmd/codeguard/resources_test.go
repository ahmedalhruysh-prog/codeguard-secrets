package main

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ahmedalhruysh-prog/codeguard-secrets/detectors"
)

func TestStreamBudget(t *testing.T) {
	e := detectors.Default()
	for i, tc := range []struct {
		args []string
		line string
		code int
	}{
		{[]string{"--max-total-size", "8", "-"}, "abcdefgh", 0},
		{[]string{"--max-total-size", "8", "-"}, "abcdefghi", 2},
		{[]string{"--max-file-size", "8", "-"}, "abcdefghijkl", 2},
		{[]string{"--timeout", "1ns", "-"}, "abcdefghi", 2},
		{[]string{"--decode-bytes", "8", "-"}, "password%3Dsynthetic-canary", 2},
		{[]string{"--max-findings", "1", "-"}, strings.Repeat("password=synthetic-canary\n", 5000), 2},
	} {
		var out, diag bytes.Buffer
		input := strings.NewReader(tc.line)
		if code := run(append([]string{"scan"}, tc.args...), input, &out, &diag, e); code != tc.code || strings.Contains(out.String()+diag.String(), "synthetic-canary") || len(tc.line) > 10000 && input.Len() == 0 {
			t.Errorf("فشل حد التدفق budget-case=%d code=%d", i, code)
		}
	}
}

func TestManagedBudget(t *testing.T) {
	t.Chdir(t.TempDir())
	if os.WriteFile("sample", []byte("password=synthetic-unique-A\npassword=synthetic-unique-B\n"), 0600) != nil {
		t.Fatal("إنشاء العينة")
	}
	for _, format := range []string{"json", "csv", "sarif", "text", "html"} {
		var out, diag bytes.Buffer
		if code := reports([]string{"report", "generate", "--format", format, "--max-output-bytes", "8"}, &out, &diag); code != 3 || out.Len() != 0 {
			t.Error("نشر تقرير مبتور")
		}
	}
	for _, flag := range [][]string{{"--max-identities", "1"}, {"--timeout", "1ns"}, {"--max-findings", "1"}} {
		var out, diag bytes.Buffer
		code := reports(append([]string{"report", "generate", "--format", "json"}, flag...), &out, &diag)
		if code != 2 || !bytes.Contains(out.Bytes(), []byte(`"complete":false`)) || bytes.Contains(out.Bytes(), []byte("synthetic-unique")) {
			t.Error("لم يُرفض نقص التغطية", code)
		}
	}
}

// نحاكي مؤقتاً انتهى أجله ولم يُجدول إشعاره بعد.
type delayedSignal struct{ context.Context }

func (delayedSignal) Deadline() (time.Time, bool) { return time.Now().Add(-time.Second), true }

func TestDelayedSignal(t *testing.T) {
	input := strings.NewReader("ordinary")
	r := guardedReader{ctx: delayedSignal{t.Context()}, src: input, left: -1}
	if n, err := r.Read(make([]byte, 1)); err != context.DeadlineExceeded || n != 0 || input.Len() != 8 {
		t.Fatal("تجاوزت القراءة الموعد قبل وصول الإشعار")
	}
}
