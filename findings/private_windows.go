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
	return accessOK(f, false) && syscall.GetFileInformationByHandle(syscall.Handle(f.Fd()), &info) == nil && info.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT == 0 && (dir || info.NumberOfLinks == 1)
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
	dll := systemDLL("crypt32.dll")
	if dll == nil {
		return nil, invalid
	}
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

// نطلب دليل النظام من النواة دون الاعتماد على متغيرات بيئة العملية.
func systemDLL(name string) *syscall.LazyDLL {
	var buf [32768]uint16
	n, _, _ := syscall.NewLazyDLL("kernel32.dll").NewProc("GetSystemDirectoryW").Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if n == 0 || n >= uintptr(len(buf)) {
		return nil
	}
	dir := syscall.UTF16ToString(buf[:n])
	if !filepath.IsAbs(dir) {
		return nil
	}
	return syscall.NewLazyDLL(filepath.Join(dir, name))
}
func mount(f *os.File) string {
	var info syscall.ByHandleFileInformation
	if syscall.GetFileInformationByHandle(syscall.Handle(f.Fd()), &info) != nil || info.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return ""
	}
	return fmt.Sprint(info.VolumeSerialNumber)
}
func trustedParent(f *os.File) bool { return accessOK(f, true) }

// نقرأ المالك وقائمة التحكم من المقبض نفسه. نرفض أنواع المنح غير المعروفة.
func accessOK(f *os.File, parent bool) bool {
	token, e := syscall.OpenCurrentProcessToken()
	if e != nil {
		return false
	}
	defer token.Close()
	user, e := token.GetTokenUser()
	if e != nil {
		return false
	}
	current, e := user.User.Sid.String()
	if e != nil {
		return false
	}
	trusted := func(s *syscall.SID) bool {
		if s == nil {
			return false
		}
		id, e := s.String()
		return e == nil && (id == current || id == "S-1-5-18" || id == "S-1-5-32-544")
	}
	type acl struct {
		revision, pad         byte
		size, count, reserved uint16
	}
	type ace struct {
		kind, flags byte
		size        uint16
		mask        uint32
		sid         uint32
	}
	var owner *syscall.SID
	var list *acl
	var descriptor syscall.Handle
	dll := systemDLL("advapi32.dll")
	if dll == nil {
		return false
	}
	get := dll.NewProc("GetSecurityInfo")
	entry := dll.NewProc("GetAce")
	if get.Find() != nil || entry.Find() != nil {
		return false
	}
	rc, _, _ := get.Call(f.Fd(), 1, 5, uintptr(unsafe.Pointer(&owner)), 0, uintptr(unsafe.Pointer(&list)), 0, uintptr(unsafe.Pointer(&descriptor)))
	if rc != 0 {
		return false
	}
	defer syscall.LocalFree(descriptor)
	if list == nil || !trusted(owner) {
		return false
	}
	for i := uintptr(0); i < uintptr(list.count); i++ {
		var a *ace
		ok, _, _ := entry.Call(uintptr(unsafe.Pointer(list)), i, uintptr(unsafe.Pointer(&a)))
		if ok == 0 || a == nil {
			return false
		}
		if a.kind == 1 || a.flags&8 != 0 {
			continue
		}
		if a.kind != 0 || a.size < 16 {
			return false
		}
		// يسمح الأب بالقراءة فقط لغير الموثوقين دون الحذف أو تغيير الملكية.
		const readOnly = 0xA01200A9
		if !trusted((*syscall.SID)(unsafe.Pointer(&a.sid))) && (!parent || a.mask & ^uint32(readOnly) != 0) {
			return false
		}
	}
	return true
}
