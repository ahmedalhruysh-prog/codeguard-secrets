package discovery

import (
	"context"
	"os"
	"runtime"
	"strconv"
	"testing"

	"github.com/ahmedalhruysh-prog/codeguard-secrets/detectors"
)

// نفحص تراكم الموارد في العملية نفسها بعد إحماء المحرك وتناوب الإلغاء والنجاح.
func TestRepeatedDiscoveryResources(t *testing.T) {
	t.Chdir(t.TempDir())
	for i := range 32 {
		put(t, strconv.Itoa(i), positive)
	}
	engine := detectors.Default()
	run := func(cancelled bool) {
		root, err := Open(".")
		if err != nil {
			t.Fatal("تعذر فتح جذر الاختبار")
		}
		defer root.Close()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		if cancelled {
			cancel()
		}
		r, err := Scan(ctx, root, engine, Defaults())
		if err != nil || r.Complete == cancelled || (!cancelled && r.Secrets != 32) {
			t.Fatal("عدم اتساق الفحص المتكرر")
		}
	}
	snapshot := func() (int, int, uint64) {
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		files, err := os.ReadDir("/proc/self/fd")
		if err != nil {
			t.Fatal("تعذر قياس الواصفات")
		}
		return len(files), runtime.NumGoroutine(), m.HeapAlloc
	}
	run(false)
	fd, g, heap := snapshot()
	for i := range 200 {
		run(i%2 == 1)
	}
	lastFD, lastG, lastHeap := snapshot()
	t.Logf("الواصفات %d ثم %d، المهام %d ثم %d، الكومة بالبايت %d ثم %d", fd, lastFD, g, lastG, heap, lastHeap)
	if lastFD > fd+2 || lastG > g+4 || lastHeap > heap+(8<<20) {
		t.Fatal("تراكم موارد غير متوقع")
	}
}
