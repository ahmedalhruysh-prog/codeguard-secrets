package main

import (
	"os"
	"strconv"
	"syscall"
)

// لا نرفع حداً مفروضاً من المضيف. يرث أبناء Git الحد الصفري.
func disableCore() { _ = syscall.Setrlimit(syscall.RLIMIT_CORE, &syscall.Rlimit{}) }

// قد يبقى الواصف الموروث عالقاً في القراءة رغم إغلاقه من خيط آخر.
// نفتح طرف القراءة نفسه بوضع غير حاجز دون تغيير أعلام الواصف الموروث.
func interruptible(f *os.File) (*os.File, error) {
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeNamedPipe == 0 {
		return f, nil
	}
	dup, err := os.OpenFile("/proc/self/fd/"+strconv.Itoa(int(f.Fd())), os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	actual, err := dup.Stat()
	if err != nil || !os.SameFile(info, actual) {
		dup.Close()
		return nil, os.ErrInvalid
	}
	return dup, nil
}
