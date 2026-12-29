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
		{"clean", []string{"scan"}, strings.NewReader("hello"), 0, `{"version":"2","findings":[]}`},
		{"match", []string{"scan", "-"}, strings.NewReader("hello\r\npassword=" + marker), 1, `{"version":"2","findings":[{"path":null,"severity":"high","confidence":"medium","fingerprint":"742560e0cc0875eadbe4dae30ed4448fabaa24964f22d8744d26034f7109b8e1","rule":"credential-assignment","line":2}]}`},
		{"path", []string{"scan", marker + "/missing"}, nil, 2, ""},
		{"usage", []string{marker}, nil, 2, ""},
		{"read", []string{"scan"}, io.MultiReader(strings.NewReader("password="+marker+"\n"), iotest.ErrReader(errors.New(marker))), 2, `{"version":"partial-2","complete":false,"reason":"read","findings":[{"path":null,"severity":"high","confidence":"medium","fingerprint":"f92dc5e910602bb3e108182a40e0ab5cc2dc6f284a1b543da3c255eaa65588b6","rule":"credential-assignment","line":1}]}`},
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

func FuzzNoLeak(f *testing.F) {
	f.Add([]byte("hello"))
	f.Add([]byte{0, 255, 13, 10})
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 65536 {
			t.Skip()
		}
		var out, diag bytes.Buffer
		const marker = "SYNTHETIC_PRIVATE_MARKER"
		input := io.MultiReader(strings.NewReader("password="+marker+"\n"), bytes.NewReader(data))
		code := run([]string{"scan", "--explain"}, input, &out, &diag, scan.Lines{detectors.Assignment{}})
		if code != 1 && code != 2 || code == 2 && out.Len() != 0 || strings.Contains(out.String()+diag.String(), marker) {
			t.Fatal("إخفاق في حجب البيانات أو رمز الخروج")
		}
	})
}

func TestFingerprintIndependence(t *testing.T) {
	engine := scan.Lines{detectors.Assignment{}}
	get := func(path, input string) string {
		report, err := engine.ScanSource(strings.NewReader(input), path)
		if err != nil || len(report.Findings) != 1 {
			t.Fatal("تعذّر اختبار البصمة")
		}
		return report.Findings[0].Fingerprint
	}
	fp := get("src/main.go", "password=11111111")
	if fp != get("src/main.go", "password=22222222") || fp == get("cmd/main.go", "password=11111111") || fp == get("src/main.go", "\npassword=11111111") {
		t.Fatal("البصمة لا تتبع الموضع وحده")
	}
}
