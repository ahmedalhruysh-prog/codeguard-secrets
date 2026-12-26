package reporting

import (
	"bytes"
	"encoding/json"
	"github.com/ahmedalhruysh-prog/codeguard-secrets/config"
	"github.com/ahmedalhruysh-prog/codeguard-secrets/findings"
	"github.com/ahmedalhruysh-prog/codeguard-secrets/scan"
	"io"
	"testing"
)

func sample(n int) findings.Report {
	r := findings.Report{Complete: true, Unique: n, Active: n, Raw: n, Occurrences: n}
	x := scan.Classification{Rule: "credential-assignment", Severity: "high", Confidence: "medium"}
	for i := range n {
		r.Groups = append(r.Groups, findings.Group{Status: "observed", Presence: "current", Locations: []findings.Location{{File: 1, Line: i + 1, Source: "worktree", LocationStatus: "unknown", Classification: x, Evidence: []scan.Classification{x}}}})
	}
	return r
}

var formats = []string{"json", "sarif", "csv", "html", "text"}

func TestInjection(t *testing.T) {
	for _, format := range formats {
		c := config.Defaults()
		c.Format = format
		for _, attack := range []string{"=SUM(A1)", "+1", "@SUM", "-1+999", "\t=SUM(A1)", "<script>", "\x1b[31m", "\r\n=1"} {
			r := sample(1)
			r.Errors = map[string]int{attack: 1}
			r.Groups[0].SecretID = attack
			var b bytes.Buffer
			if code, e := Write(&b, r, c, 0); code != 2 || e != nil || bytes.Contains(b.Bytes(), []byte(attack)) {
				t.Fatal("تسريب في التقرير", format)
			}
			r.Groups[0].Locations[0].Rule = attack
			b.Reset()
			if _, e := Write(&b, r, c, 0); e == nil || b.Len() != 0 {
				t.Fatal("قبول معرّف غير موثوق")
			}
		}
	}
}
func TestLarge(t *testing.T) {
	r := sample(10000)
	for _, format := range formats {
		c := config.Defaults()
		c.Format = format
		if code, e := Write(io.Discard, r, c, 0); e != nil || code != 1 {
			t.Fatal("فشل التقرير الكبير", format)
		}
	}
	var b bounded
	if _, e := b.Write(make([]byte, MaxOutput+1)); e == nil {
		t.Fatal("تجاوز حد الإخراج")
	}
}
func BenchmarkRender(b *testing.B) {
	r := sample(4000)
	for _, format := range formats {
		b.Run(format, func(b *testing.B) {
			c := config.Defaults()
			c.Format = format
			var out bytes.Buffer
			for b.Loop() {
				out.Reset()
				if _, e := Write(&out, r, c, 0); e != nil {
					b.Fatal(e)
				}
			}
			b.ReportMetric(float64(out.Len()), "bytes/report")
		})
	}
}

func TestMixedSuppressions(t *testing.T) {
	r := sample(2)
	r.Groups[0].Locations = append(r.Groups[0].Locations, r.Groups[1].Locations[0])
	r.Groups = r.Groups[:1]
	r.Unique = 1
	r.Active = 1
	r.Suppressed = 1
	r.Groups[0].Locations[0].Exception = 1
	c := config.Defaults()
	c.Format = "sarif"
	var out bytes.Buffer
	code, e := Write(&out, r, c, 0)
	var doc struct {
		Runs []struct {
			Results []struct{ Suppressions []json.RawMessage }
		}
	}
	if e != nil || code != 1 || json.Unmarshal(out.Bytes(), &doc) != nil || len(doc.Runs) != 1 || len(doc.Runs[0].Results) != 2 || len(doc.Runs[0].Results[0].Suppressions) != 1 || len(doc.Runs[0].Results[1].Suppressions) != 0 {
		t.Fatal("انتقال الاستثناء إلى نتيجة نشطة")
	}
}
