package main

import (
	"os"
	"strconv"
	"strings"
	"syscall"
)

// نثبّت كل مكوّن بواصف مستقل. يسمح O_PATH بفحص النوع دون تشغيل الجهاز أو انتظار كاتب.
func openRegular(name string) (*os.File, error) {
	const oPath = 0x200000
	dir, err := os.Open(".")
	if err != nil {
		return nil, err
	}
	for part := range strings.SplitSeq(name, "/") {
		fd, err := syscall.Openat(int(dir.Fd()), part, oPath|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		dir.Close()
		if err != nil {
			return nil, err
		}
		dir = os.NewFile(uintptr(fd), "input")
	}
	defer dir.Close()
	info, err := dir.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, os.ErrInvalid
	}
	// نفتح الواصف المثبّت عبر نظام ملفات العمليات الموثوق دون إعادة اجتياز اسم المستخدم.
	f, err := os.OpenFile("/proc/self/fd/"+strconv.FormatUint(uint64(dir.Fd()), 10), os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	actual, err := f.Stat()
	if err != nil || !actual.Mode().IsRegular() || !os.SameFile(info, actual) {
		f.Close()
		return nil, os.ErrInvalid
	}
	return f, nil
}
