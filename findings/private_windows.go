package findings

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"unsafe"
)

const readFlags = os.O_RDONLY

func linked(i os.FileInfo) bool {
	return i.Sys().(*syscall.Win32FileAttributeData).FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0
}
func private(f *os.File, dir bool) bool {
	var info syscall.ByHandleFileInformation
	return syscall.GetFileInformationByHandle(syscall.Handle(f.Fd()), &info) == nil && info.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT == 0 && (dir || info.NumberOfLinks == 1)
}

// نربط حماية المفتاح بحساب Windows الحالي دون إظهار واجهة تفاعلية.
func protect(data []byte, seal bool) ([]byte, error) {
	if len(data) == 0 {
		return nil, invalid
	}
	type blob struct {
		size uint32
		ptr  *byte
	}
	src := blob{uint32(len(data)), &data[0]}
	var dst blob
	name := "CryptUnprotectData"
	if seal {
		name = "CryptProtectData"
	}
	dll := syscall.NewLazyDLL(filepath.Join(os.Getenv("SystemRoot"), "System32", "crypt32.dll"))
	proc := dll.NewProc(name)
	if proc.Find() != nil {
		return nil, invalid
	}
	ok, _, _ := proc.Call(uintptr(unsafe.Pointer(&src)), 0, 0, 0, 0, 1, uintptr(unsafe.Pointer(&dst)))
	if ok == 0 {
		return nil, invalid
	}
	defer syscall.LocalFree(syscall.Handle(unsafe.Pointer(dst.ptr)))
	raw := unsafe.Slice(dst.ptr, dst.size)
	defer clear(raw)
	return slices.Clone(raw), nil
}

func rootID() (string, error) {
	f, err := os.Open(".")
	if err != nil {
		return "", invalid
	}
	defer f.Close()
	var info syscall.ByHandleFileInformation
	if syscall.GetFileInformationByHandle(syscall.Handle(f.Fd()), &info) != nil {
		return "", invalid
	}
	return fmt.Sprintf("%d:%d:%d", info.VolumeSerialNumber, info.FileIndexHigh, info.FileIndexLow), nil
}
