package findings

import (
	"os/exec"
	"path/filepath"
	"testing"
)

func TestACL(t *testing.T) {
	for _, target := range []string{".", "..", "key"} {
		t.Run("acl"+target, func(t *testing.T) {
			s, o := setup(t)
			path := s.root.Name()
			t.Run("dpapi", func(t *testing.T) {
				t.Setenv("SystemRoot", t.TempDir())
				run(t, s, "scan", o)
			})
			grant := "R"
			if target == ".." {
				grant = "M"
			}
			if exec.Command("icacls.exe", filepath.Join(path, target), "/grant", "*S-1-1-0:"+grant).Run() != nil {
				t.Fatal("تغيير الصلاحيات")
			}
			if _, e := s.Run(t.Context(), "scan", o); e == nil {
				t.Fatal("قبول صلاحيات ضعيفة")
			}
		})
	}
}
