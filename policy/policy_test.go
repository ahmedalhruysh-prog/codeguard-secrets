package policy

import (
	"github.com/ahmedalhruysh-prog/codeguard-secrets/findings"
	"github.com/ahmedalhruysh-prog/codeguard-secrets/scan"
	"testing"
)

func TestDecision(t *testing.T) {
	x := findings.Location{Evidence: []scan.Classification{{Severity: "low", Confidence: "low"}, {Severity: "high", Confidence: "medium"}}}
	r := findings.Report{Complete: true, Groups: []findings.Group{{Locations: []findings.Location{x}}}}
	for _, tc := range []struct {
		s    Settings
		want int
	}{{Settings{Profile: "strict"}, 1}, {Settings{Profile: "balanced"}, 1}, {Settings{Profile: "permissive"}, 0}, {Settings{"custom", "low", "low", 1}, 0}, {Settings{Profile: "invalid"}, 3}} {
		if d := Evaluate(r, tc.s); d.Code != tc.want || d.Violations > 1 {
			t.Fatal("قرار خاطئ")
		}
	}
	s := Settings{Profile: "strict"}
	r.Groups[0].Locations[0].Exception = 1
	if Evaluate(r, s).Code != 0 {
		t.Fatal("إهمال الاستثناء")
	}
	r.Complete = false
	if Evaluate(r, s).Code != 2 {
		t.Fatal("قبول فحص جزئي")
	}
}
