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
				t.Fatal("expected failure without partial report")
			}
		} else if err != nil || len(r.Findings) != tc.want {
			t.Fatal("unexpected boundary behavior")
		}
	}
}
