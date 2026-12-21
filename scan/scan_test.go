package scan

import (
	"strings"
	"testing"
)

type always struct{}

func (always) ID() string        { return "test" }
func (always) Match([]byte) bool { return true }

func TestLimits(t *testing.T) {
	for _, tc := range []struct {
		input string
		want  int
	}{
		{strings.Repeat("a", MaxLine) + "\r\n", 1},
		{strings.Repeat("a", MaxLine+1), -1},
		{strings.Repeat("x\n", MaxFindings), MaxFindings},
		{strings.Repeat("x\n", MaxFindings+1), -1},
	} {
		r, err := (Lines{always{}}).Scan(strings.NewReader(tc.input))
		if tc.want < 0 {
			if err == nil || len(r.Findings) != 0 {
				t.Fatal("كان المتوقع فشل الفحص دون تقرير جزئي")
			}
		} else if err != nil || len(r.Findings) != tc.want {
			t.Fatal("نتيجة غير متوقعة عند حدود الفحص")
		}
	}
}

func (always) Severity() string   { return "high" }
func (always) Confidence() string { return "medium" }

func FuzzSafePath(f *testing.F) {
	for _, name := range []string{"src/a.go", "../a", "/abs", "a/./b", "a\\b", "a//b"} {
		f.Add(name)
	}
	f.Fuzz(func(t *testing.T, name string) {
		if SafePath(name) && (publicPath("private-"+name+"/main.go") || publicPath("src/private-"+name)) {
			t.Fatal("سُمح بنشر اسم غير معتمد")
		}
		if !SafePath(name) {
			return
		}
		for part := range strings.SplitSeq(name, "/") {
			if part == "" || part == "." || part == ".." || strings.ContainsAny(part, "\\:\x00\r\n") {
				t.Fatal("مسار غير آمن")
			}
		}
	})
}
