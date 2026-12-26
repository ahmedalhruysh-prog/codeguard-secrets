package gitscan

import "testing"

func TestReuseRootAndBoundObjects(t *testing.T) {
	p := create(t)
	p.write("one", "password="+secret)
	p.commit()
	for range 12 {
		p.git("commit", "--allow-empty", "-qm", "synthetic")
	}
	p.write("two", "ordinary")
	p.commit()
	o := Defaults()
	for _, workers := range []int{1, 2, 4, 8} {
		o.Workers = workers
		r := p.scan(o)
		if !r.Complete || r.Objects != 2 || r.Commits != 14 || r.Entries != 15 || len(r.Findings) != 14 {
			t.Fatal("اختلال محاسبة اللقطات المتكررة")
		}
		seen := map[string]bool{}
		for _, hit := range r.Findings {
			if seen[hit.Commit] || hit.File != 1 {
				t.Fatal("تكرار موضع أو تغيّر ترتيب")
			}
			seen[hit.Commit] = true
		}
	}
	o.MaxObjects = 1
	if r := p.scan(o); r.Complete || r.Errors["objects"] == 0 {
		t.Fatal("تجاوز حد الكائنات بصمت")
	}
}
