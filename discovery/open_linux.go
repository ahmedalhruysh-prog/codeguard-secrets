package discovery

import (
	"errors"
	"io/fs"
	"os"
	"strconv"
	"strings"
	"syscall"
)

// نتحقق من معرّف التركيب نفسه لكشف التركيبات الرابطة على الجهاز نفسه.
func mountID(f *os.File) (string, error) {
	var stat syscall.Statfs_t
	// نرفض أنظمة العمليات والنواة والتصحيح حتى لو كانت هي دليل العمل.
	if syscall.Fstatfs(int(f.Fd()), &stat) != nil {
		return "", os.ErrInvalid
	}
	switch stat.Type {
	case 0x9fa0, 0x62656572, 0x64626720, 0x74726163:
		return "", os.ErrInvalid
	}
	data, err := os.ReadFile("/proc/self/fdinfo/" + strconv.FormatUint(uint64(f.Fd()), 10))
	if err != nil {
		return "", err
	}
	for line := range strings.SplitSeq(string(data), "\n") {
		if id, ok := strings.CutPrefix(line, "mnt_id:"); ok && strings.TrimSpace(id) != "" {
			return strings.TrimSpace(id), nil
		}
	}
	return "", os.ErrInvalid
}

func single(info os.FileInfo) bool { return info.Sys().(*syscall.Stat_t).Nlink == 1 }

// لا نفتح الجهاز أو الأنبوب للقراءة حتى أثناء تبديل الأسماء المتزامن.
func child(parent *os.File, name, mount string) (*os.File, string) {
	const oPath = 0x200000
	if name == "." || !fs.ValidPath(name) || strings.Contains(name, "/") {
		return nil, "unsafe"
	}
	fd, err := syscall.Openat(int(parent.Fd()), name, oPath|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil, "missing"
	}
	if err != nil {
		return nil, "access"
	}
	pin := os.NewFile(uintptr(fd), "input")
	defer pin.Close()
	info, err := pin.Stat()
	if err != nil {
		return nil, "access"
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, "symlink"
	}
	if !info.IsDir() && !info.Mode().IsRegular() {
		return nil, "special"
	}
	if !info.IsDir() && !single(info) {
		return nil, "hardlink"
	}
	id, err := mountID(pin)
	if err != nil {
		return nil, "access"
	}
	if id != mount {
		return nil, "mount"
	}
	f, err := os.OpenFile("/proc/self/fd/"+strconv.Itoa(fd), os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, "access"
	}
	actual, err := f.Stat()
	if err != nil || !os.SameFile(info, actual) || (!actual.IsDir() && !single(actual)) {
		f.Close()
		return nil, "changed"
	}
	return f, ""
}

// يحدد دليل العمل الموثوق حدود التركيب حتى عند فتح هدف صريح.
func Open(name string) (*os.File, error) {
	if !fs.ValidPath(name) {
		return nil, os.ErrInvalid
	}
	dir, err := os.Open(".")
	if err != nil {
		return nil, os.ErrInvalid
	}
	if name == "." {
		return dir, nil
	}
	id, err := mountID(dir)
	if err != nil {
		dir.Close()
		return nil, os.ErrInvalid
	}
	for part := range strings.SplitSeq(name, "/") {
		next, reason := child(dir, part, id)
		dir.Close()
		if reason != "" {
			return nil, os.ErrInvalid
		}
		dir = next
	}
	return dir, nil
}

// نتحقق من زمن تغيّر الحالة أيضاً لكشف الكتابة بالحجم نفسه حتى عند استعادة زمن التعديل.
func Unchanged(f *os.File, before os.FileInfo) bool {
	after, err := f.Stat()
	return err == nil && single(after) && os.SameFile(before, after) && before.Size() == after.Size() &&
		before.ModTime().Equal(after.ModTime()) && before.Sys().(*syscall.Stat_t).Ctim == after.Sys().(*syscall.Stat_t).Ctim
}
