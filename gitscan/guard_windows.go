package gitscan

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// نرفض نقاط إعادة التوجيه بما فيها روابط المجلدات ونقاط تركيب وحدات التخزين.
func identity(path string) (uint64, error) {
	name, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return 0, invalid
	}
	h, err := syscall.CreateFile(name, 0, syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE, nil, syscall.OPEN_EXISTING, syscall.FILE_FLAG_BACKUP_SEMANTICS|syscall.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return 0, invalid
	}
	defer syscall.CloseHandle(h)
	var info syscall.ByHandleFileInformation
	if syscall.GetFileInformationByHandle(h, &info) != nil || info.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0 || info.FileAttributes&syscall.FILE_ATTRIBUTE_DIRECTORY == 0 && info.NumberOfLinks != 1 {
		return 0, invalid
	}
	return uint64(info.VolumeSerialNumber), nil
}

var (
	kernel    = syscall.NewLazyDLL("kernel32.dll")
	createJob = kernel.NewProc("CreateJobObjectW")
	joinJob   = kernel.NewProc("AssignProcessToJobObject")
	killJob   = kernel.NewProc("TerminateJobObject")
)

// نفضّل الملف التنفيذي الأصلي في تثبيت Git for Windows لتفادي بقاء عملية وسيطة.
func (c *command) Start() error {
	dir := filepath.Dir(c.Path)
	if strings.EqualFold(filepath.Base(dir), "cmd") {
		native := filepath.Join(filepath.Dir(dir), "mingw64", "bin", "git.exe")
		if fi, err := os.Stat(native); err == nil && fi.Mode().IsRegular() {
			c.Path = native
			c.Args[0] = native
		}
	}
	job, _, _ := createJob.Call(0, 0)
	if job == 0 {
		return invalid
	}
	ready := make(chan struct{})
	c.release = func() { killJob.Call(job, 1); syscall.CloseHandle(syscall.Handle(job)) }
	c.Cancel = func() error {
		<-ready
		if ok, _, _ := killJob.Call(job, 1); ok == 0 {
			return c.Process.Kill()
		}
		return nil
	}
	if err := c.Cmd.Start(); err != nil {
		c.release()
		return invalid
	}
	// يتطلب إلحاق العملية صلاحيتَي الإنهاء وضبط الحصة.
	h, err := syscall.OpenProcess(0x0101, false, uint32(c.Process.Pid))
	var assigned uintptr
	if err == nil {
		assigned, _, _ = joinJob.Call(job, uintptr(h))
		syscall.CloseHandle(h)
	}
	close(ready)
	if assigned == 0 {
		_ = c.Process.Kill()
		_ = c.Wait()
		return invalid
	}
	return nil
}
