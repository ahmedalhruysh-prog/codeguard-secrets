package findings

import "testing"

func TestIdentityBudgetBlocksBaseline(t *testing.T) {
	s, o := setup(t)
	o.MaxIdentities = 1
	put(t, "a", "password=synthetic-test-one\npassword=synthetic-test-two")
	r := run(t, s, "create", o)
	if r.Complete || r.AbsenceEvaluated || r.Unique != 1 || r.Errors["identity"] != 1 {
		t.Fatal("تجاوز عدد الهويات دون بيان النقص")
	}
	if _, err := s.Load(); err == nil {
		t.Fatal("حُفظ خط أساس جزئي")
	}
}

func TestPositionCompatibility(t *testing.T) {
	s, _ := setup(t)
	c := collector{store: s}
	for _, p := range []string{"a", "b", "a", "history\x00synthetic"} {
		if c.positionID(p) != s.token("position", []byte(p)) {
			t.Fatal("تغيرت بصمة الموضع")
		}
	}
}
