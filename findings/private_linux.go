package findings

import (
	"fmt"
	"os"
	"strings"
	"syscall"
)

const readFlags = os.O_RDONLY | syscall.O_NOFOLLOW | syscall.O_NONBLOCK

func linked(i os.FileInfo) bool { return i.Mode()&os.ModeSymlink != 0 }
func private(f *os.File, dir bool) bool {
	i, err := f.Stat()
	if err != nil || i.Mode().Perm()&0077 != 0 {
		return false
	}
	st := i.Sys().(*syscall.Stat_t)
	return st.Uid == uint32(os.Geteuid()) && i.IsDir() == dir && (dir || i.Mode().IsRegular() && st.Nlink == 1)
}
func protect(data []byte, _ bool) ([]byte, error) { return data, nil }

// نميّز إعادة استعمال المسار نفسه لمشروع آخر عن تغيّر ملفات المشروع.
func rootID() (string, error) {
	f, err := os.Stat(".")
	if err != nil {
		return "", invalid
	}
	info := f.Sys().(*syscall.Stat_t)
	return fmt.Sprintf("%d:%d", info.Dev, info.Ino), nil
}

func trustedParent(f *os.File) bool {
	i, e := f.Stat()
	return e == nil && i.IsDir() && i.Mode().Perm()&0022 == 0 && i.Sys().(*syscall.Stat_t).Uid == uint32(os.Geteuid())
}

func mount(f *os.File) string {
	data, e := os.ReadFile(fmt.Sprintf("/proc/self/fdinfo/%d", f.Fd()))
	if e == nil {
		for line := range strings.SplitSeq(string(data), "\n") {
			if id, ok := strings.CutPrefix(line, "mnt_id:"); ok {
				return strings.TrimSpace(id)
			}
		}
	}
	return ""
}
