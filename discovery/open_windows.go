package discovery

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

func handle(f *os.File) (syscall.ByHandleFileInformation, error) {
	var h syscall.ByHandleFileInformation
	err := syscall.GetFileInformationByHandle(syscall.Handle(f.Fd()), &h)
	return h, err
}

func mountID(f *os.File) (string, error) {
	h, err := handle(f)
	if err != nil || h.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return "", os.ErrInvalid
	}
	return fmt.Sprint(h.VolumeSerialNumber), nil
}

// لا نتتبع نقاط إعادة التوجيه أو أسماء الأجهزة المحجوزة على Windows.
func child(parent *os.File, name, mount string) (*os.File, string) {
	if !filepath.IsLocal(name) || name == "." || strings.ContainsAny(name, "/\\:") || strings.TrimRight(name, ". ") != name {
		return nil, "unsafe"
	}
	path := filepath.Join(parent.Name(), name)
	before, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil, "missing"
	}
	if err != nil {
		return nil, "access"
	}
	if before.Sys().(*syscall.Win32FileAttributeData).FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return nil, "symlink"
	}
	if !before.IsDir() && !before.Mode().IsRegular() {
		return nil, "special"
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, "access"
	}
	after, err := f.Stat()
	if err != nil || !os.SameFile(before, after) {
		f.Close()
		return nil, "changed"
	}
	volume, err := mountID(f)
	if err != nil || mount != volume {
		f.Close()
		return nil, "mount"
	}
	if !after.IsDir() {
		h, err := handle(f)
		if err != nil || h.NumberOfLinks != 1 {
			f.Close()
			return nil, "hardlink"
		}
	}
	return f, ""
}
func Open(name string) (*os.File, error) {
	if !fs.ValidPath(name) {
		return nil, os.ErrInvalid
	}
	dir, err := os.Open(".")
	if err != nil || name == "." {
		return dir, err
	}
	id, err := mountID(dir)
	if err != nil {
		dir.Close()
		return nil, err
	}
	for part := range strings.SplitSeq(name, "/") {
		next, why := child(dir, part, id)
		dir.Close()
		if why != "" {
			return nil, os.ErrInvalid
		}
		dir = next
	}
	return dir, nil
}
func Unchanged(f *os.File, before os.FileInfo) bool {
	h, err := handle(f)
	if err != nil || h.NumberOfLinks != 1 {
		return false
	}
	after, err := f.Stat()
	return err == nil && os.SameFile(before, after) && before.Size() == after.Size() && before.ModTime().Equal(after.ModTime())
}
