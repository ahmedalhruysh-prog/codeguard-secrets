package main

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/ahmedalhruysh-prog/codeguard-secrets/detectors"
	"github.com/ahmedalhruysh-prog/codeguard-secrets/scan"
)

func TestCLI(t *testing.T) {
	const marker = "synthetic-canary-94723"
	for _, tc := range []struct {
		name  string
		args  []string
		input io.Reader
		code  int
		want  string
	}{
		{"clean", []string{"scan"}, strings.NewReader("hello"), 0, `{"version":"1","findings":[]}`},
		{"match", []string{"scan", "-"}, strings.NewReader("hello\r\npassword=" + marker), 1, `{"version":"1","findings":[{"rule":"credential-assignment","line":2}]}`},
		{"path", []string{"scan", marker + "/missing"}, nil, 2, ""},
		{"usage", []string{marker}, nil, 2, ""},
		{"read", []string{"scan"}, io.MultiReader(strings.NewReader("password="+marker+"\n"), iotest.ErrReader(errors.New(marker))), 2, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out, diag bytes.Buffer
			code := run(tc.args, tc.input, &out, &diag, scan.Lines{detectors.Assignment{}})
			if strings.Contains(out.String()+diag.String(), marker) {
				t.Fatal("تسرّبت قيمة الاختبار")
			}
			if code != tc.code || strings.TrimSpace(out.String()) != tc.want || (diag.Len() > 0) != (code == 2) {
				t.Fatalf("سلوك غير متوقع لواجهة الأوامر (رمز الخروج %d)", code)
			}
		})
	}
}

func TestArabicReport(t *testing.T) {
	for _, input := range []string{"hello", "password=synthetic-canary"} {
		var plain, report, diag bytes.Buffer
		engine := scan.Lines{detectors.Assignment{}}
		code := run([]string{"scan"}, strings.NewReader(input), &plain, io.Discard, engine)
		got := run([]string{"scan", "--explain", "-"}, strings.NewReader(input), &report, &diag, engine)
		want := "لم ترصد"
		if code == 1 {
			want = "السطر 1 — بيانات اعتماد"
		}
		if got != code || !bytes.Equal(plain.Bytes(), report.Bytes()) || !strings.Contains(diag.String(), want) || strings.Contains(diag.String()+report.String(), "synthetic-canary") {
			t.Fatal("فشل التحقق من الشرح العربي أو توافق التقرير")
		}
	}
}
