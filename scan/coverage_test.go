package scan

import (
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"
)

func TestAnalyzerContract(t *testing.T) {
	match := Match{Rule: "test", Severity: "medium", Confidence: "low"}
	a := Analyzer(func([]byte) []Match { return []Match{match, match, {Limits: DecodeLimit | MatchLimit}} })
	r, err := a.ScanSource(strings.NewReader("data"), "src/main.go")
	if err != nil || r.Limits != DecodeLimit|MatchLimit || len(r.Findings) != 2 || r.Findings[0].Path == nil || *r.Findings[0].Path != "src/main.go" {
		t.Fatal("فشل نقل النتائج أو حدود التغطية")
	}
	if r.Findings[0].Fingerprint != fingerprint("src/main.go", "test", 1) || r.Findings[1].Fingerprint == r.Findings[0].Fingerprint {
		t.Fatal("بصمة الموضع غير صحيحة")
	}
	r, err = a.ScanSource(strings.NewReader("data"), "private/file")
	if err != nil || r.Findings[0].Path != nil || r.Findings[0].Fingerprint != fingerprint("", "test", 1) {
		t.Fatal("لم يُحجب المسار")
	}
	var limits Limits
	if err = a.ScanTo(strings.NewReader("x"), "", func(Finding) bool { return true }); !errors.As(err, &limits) || limits != DecodeLimit|MatchLimit {
		t.Fatal("لم يصل إشعار محدودية التغطية")
	}
	if err = a.ScanTo(strings.NewReader("x"), "", func(Finding) bool { return false }); !errors.Is(err, ErrLimit) {
		t.Fatal("فشل إيقاف البث")
	}
	for _, tc := range []struct {
		r    io.Reader
		path string
	}{
		{strings.NewReader("x"), "../file"},
		{io.MultiReader(strings.NewReader("x\n"), iotest.ErrReader(errors.New("private-marker"))), ""},
		{strings.NewReader(strings.Repeat("x\n", MaxFindings)), ""},
	} {
		r, err = a.ScanSource(tc.r, tc.path)
		if err == nil || len(r.Findings) != 0 || strings.Contains(err.Error(), "private-marker") {
			t.Fatal("فشل حجب تقرير أو تشخيص غير صالح")
		}
	}
	invalid := Analyzer(func([]byte) []Match { return []Match{{Rule: "invalid rule"}} })
	if _, err := invalid.ScanSource(strings.NewReader("x"), ""); err == nil {
		t.Fatal("قُبلت بيانات وصفية غير صالحة")
	}
}
