package gitscan

import (
	"context"
	"os"
	"runtime"
	"syscall"
	"testing"
	"time"

	"github.com/ahmedalhruysh-prog/codeguard-secrets/detectors"
)

func TestRepeatedShutdown(t *testing.T) {
	p := create(t)
	p.write("a", "password="+secret)
	p.commit()
	e := detectors.Default()
	live := func() (int, uint64) {
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		files, err := os.ReadDir("/proc/self/fd")
		if err != nil {
			t.Fatal("تعذّر قياس الواصفات")
		}
		return len(files), m.HeapAlloc
	}
	if !p.scan(Defaults()).Complete {
		t.Fatal("فشل التهيئة")
	}
	descriptors, heap := live()
	for i := range 20 {
		ctx, cancel := context.WithCancel(context.Background())
		r, err := open(ctx, p.root)
		if err != nil {
			t.Fatal("تهيئة الاختبار")
		}
		b, err := r.startBatch()
		if err != nil {
			t.Fatal("بدء العامل")
		}
		if i%2 == 0 {
			cancel()
		} else {
			timer := time.AfterFunc(time.Millisecond, cancel)
			<-ctx.Done()
			timer.Stop()
		}
		if b.cmd.Wait() == nil {
			t.Fatal("لم يُلغ العامل")
		}
		if err := syscall.Kill(-b.cmd.Process.Pid, 0); err != syscall.ESRCH {
			t.Fatal("بقيت مجموعة عمليات")
		}
		if os.RemoveAll(r.root) != nil {
			t.Fatal("تنظيف")
		}
		if s := Scan(context.Background(), p.root, e, Defaults()); !s.Complete {
			t.Fatal("فشل التكرار")
		}
	}
	after, end := live()
	t.Logf("الواصفات %d ثم %d، الذاكرة الحية %d ثم %d بايت", descriptors, after, heap, end)
	if after > descriptors+2 || end > heap+4<<20 {
		t.Fatal("نمو الموارد بعد التكرار")
	}
}
