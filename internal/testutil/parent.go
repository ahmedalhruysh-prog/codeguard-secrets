// تهيئة دليل اصطناعي خاص لاختبارات المخزن على Windows.
package testutil

import (
	"os/exec"
	"os/user"
	"runtime"
	"testing"
)

func Parent(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if runtime.GOOS == "windows" {
		u, e := user.Current()
		if e != nil || exec.Command("icacls.exe", dir, "/inheritance:r", "/grant:r", "*"+u.Uid+":(OI)(CI)F", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F").Run() != nil {
			t.Fatal("إعداد صلاحيات الاختبار")
		}
	}
	return dir
}
