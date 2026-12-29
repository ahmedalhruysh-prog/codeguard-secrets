// تفصل حزمة policy قرار القبول عن اختيار قواعد الكشف.
package policy

import (
	"fmt"
	"github.com/ahmedalhruysh-prog/codeguard-secrets/findings"
)

type Settings struct {
	Profile       string `json:"profile"`
	MinSeverity   string `json:"minSeverity"`
	MinConfidence string `json:"minConfidence"`
	MaxNew        int    `json:"maxNew"`
}
type Decision struct {
	Code       int    `json:"code"`
	Reason     string `json:"reason"`
	Violations int    `json:"violations"`
}

func rank(v string) int { return map[string]int{"low": 1, "medium": 2, "high": 3}[v] }
func (s Settings) Resolve() (Settings, bool) {
	if s.Profile != "custom" && (s.MinSeverity != "" || s.MinConfidence != "" || s.MaxNew != 0) {
		return Settings{}, false
	}
	switch s.Profile {
	case "strict":
		s.MinSeverity = "low"
		s.MinConfidence = "low"
	case "balanced":
		s.MinSeverity = "medium"
		s.MinConfidence = "medium"
	case "permissive":
		s.MinSeverity = "high"
		s.MinConfidence = "high"
	case "custom":
	default:
		return Settings{}, false
	}
	return s, rank(s.MinSeverity) > 0 && rank(s.MinConfidence) > 0 && s.MaxNew >= 0 && s.MaxNew <= 10000
}

// نحسب المواضع النشطة مرة واحدة مهما تعددت الأدلة المطابقة.
func Evaluate(r findings.Report, s Settings) Decision {
	effective, ok := s.Resolve()
	if !ok {
		return Decision{3, "سياسة غير صالحة", 0}
	}
	n, eligible := 0, 0
	for _, g := range r.Groups {
		for _, l := range g.Locations {
			if l.Exception != 0 || l.LocationStatus == "previous" {
				continue
			}
			eligible++
			for _, e := range l.Evidence {
				if rank(e.Severity) >= rank(effective.MinSeverity) && rank(e.Confidence) >= rank(effective.MinConfidence) {
					n++
					break
				}
			}
		}
	}
	d := Decision{0, "عدد المواضع المطابقة ضمن الحد المسموح", n}
	if !r.Complete || len(r.Errors) > 0 {
		d = Decision{2, "الفحص غير مكتمل", n}
	} else if n > effective.MaxNew {
		d = Decision{1, "تجاوز عدد المواضع النشطة المطابقة الحد المسموح", n}
	}
	if eligible > n {
		d.Reason += fmt.Sprintf("، عدد المواضع النشطة دون عتبات السياسة %d", eligible-n)
	}
	return d
}
