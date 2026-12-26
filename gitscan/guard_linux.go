package gitscan

import (
	"os"
	"runtime"
	"strconv"
	"strings"
	"syscall"
)

// نستخدم واصفاً لا يقرأ الأجهزة أو الأنابيب ونقارن هوية التركيب حتى للتركيبات الرابطة.
func identity(path string) (uint64, error) {
	const oPath = 0x200000
	fd, err := syscall.Open(path, oPath|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return 0, invalid
	}
	defer syscall.Close(fd)
	var st syscall.Stat_t
	if syscall.Fstat(fd, &st) != nil || (st.Mode&syscall.S_IFMT != syscall.S_IFDIR && (st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Nlink != 1)) {
		return 0, invalid
	}
	data, err := os.ReadFile("/proc/self/fdinfo/" + strconv.Itoa(fd))
	if err != nil {
		return 0, invalid
	}
	for line := range strings.SplitSeq(string(data), "\n") {
		if id, ok := strings.CutPrefix(line, "mnt_id:"); ok {
			return strconv.ParseUint(strings.TrimSpace(id), 10, 64)
		}
	}
	return 0, invalid
}

func (c *command) Start() error {
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
	c.Cancel = func() error {
		if err := syscall.Kill(-c.Process.Pid, syscall.SIGKILL); err == syscall.ESRCH {
			return os.ErrProcessDone
		} else {
			return err
		}
	}
	// ترتبط Pdeathsig بالخيط الذي أنشأ الابن. نثبته إلى أن يجمع Wait حالة الابن.
	ready := make(chan error)
	release := make(chan struct{})
	c.release = func() { close(release) }
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		err := c.Cmd.Start()
		ready <- err
		if err == nil {
			<-release
		}
	}()
	return <-ready
}
