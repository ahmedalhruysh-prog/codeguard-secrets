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

// ننهي خيط المستدعي عمداً مع بقاء العملية وسياق الفحص حيّين.
func TestBatchSurvivesCallerThread(t *testing.T) {
	p := create(t)
	p.write("a", "ordinary")
	p.commit()
	r, e := open(t.Context(), p.root)
	if e != nil {
		t.Fatal("إعداد اللقطة")
	}
	defer os.RemoveAll(r.root)
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	done := make(chan struct{})
	var b *batch
	var tid int
	var launch func()
	launch = func() {
		runtime.LockOSThread()
		// يحتفظ Go بخيط العملية الرئيسي حتى بعد خروج المهمة المرتبطة به.
		if syscall.Gettid() == os.Getpid() {
			go launch()
			<-done
			runtime.UnlockOSThread()
			return
		}
		tid = syscall.Gettid()
		b, e = r.startBatch()
		close(done)
		// الخروج دون فك القفل يجعل Go ينهي الخيط.
	}
	go launch()
	<-done
	if e != nil {
		t.Fatal("تشغيل Git")
	}
	defer b.close()
	deadline := time.Now().Add(5 * time.Second)
	for syscall.Tgkill(os.Getpid(), tid, 0) == nil {
		if time.Now().After(deadline) || t.Context().Err() != nil {
			t.Fatal("بقي الخيط")
		}
		runtime.Gosched()
	}
	if _, e := b.input.Write([]byte("HEAD\n")); e != nil {
		t.Fatal("توقف Git عند خروج الخيط")
	}
	if _, e := b.output.ReadSlice('\n'); e != nil {
		t.Fatal("فقد استجابة Git عند خروج الخيط")
	}
}
