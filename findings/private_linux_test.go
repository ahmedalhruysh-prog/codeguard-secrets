package findings

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

// نستبدل الدليل عند أول نقطة إلغاء أثناء الفحص لاختبار التحقق الختامي حتمياً.
type swapContext struct {
	context.Context
	once sync.Once
	swap func()
}

func (c *swapContext) Err() error { c.once.Do(c.swap); return c.Context.Err() }
func TestSwap(t *testing.T) {
	s, o := setup(t)
	put(t, "a", "password="+marker)
	path := s.root.Name()
	ctx := &swapContext{Context: t.Context(), swap: func() {
		if os.Rename(path, path+".old") != nil || Init(path) != nil {
			t.Error("تعذر تبديل المخزن")
		}
	}}
	if _, e := s.Run(ctx, "create", o); e == nil {
		t.Fatal("قبول تبديل المخزن")
	}
	for _, p := range []string{path, path + ".old"} {
		if _, e := os.Stat(filepath.Join(p, "baseline.json")); !os.IsNotExist(e) {
			t.Fatal("كتابة بعد التبديل")
		}
	}
}
func TestParentPermissions(t *testing.T) {
	s, o := setup(t)
	if os.Chmod(filepath.Dir(s.root.Name()), 0777) != nil {
		t.Fatal("تغيير الصلاحيات")
	}
	if _, e := s.Run(t.Context(), "scan", o); e == nil {
		t.Fatal("قبول أب قابل للكتابة")
	}
}
