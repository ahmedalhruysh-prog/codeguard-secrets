package detectors

import (
	"bytes"
	"reflect"
	"testing"
)

// تُقارن بوابة الرفض بالمسار الكامل لتشمل إشارات نقص التغطية أيضاً.
func FuzzPrefilter(f *testing.F) {
	for _, s := range []string{"return a + b", "x\x00y", "Cookie: session_id=112233", "gh" + "p_" + sample, "gh%70_" + sample, "'a'+'c'", "aaaaaaaaaaaaaaaa", "كلمة_المرور='kxyz'"} {
		f.Add([]byte(s))
	}
	fast := Default()
	// قاعدة إضافية لا تقبل أي نص، فتُعطّل الاختصار فقط.
	slow, err := New(Rule{"unreachable-test", "high", "", "a^", 80})
	if err != nil {
		f.Fatal("تعذر بناء مرجع الاختبار")
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) < 8 || len(data) > 8192 || candidate(data) {
			return
		}
		if !reflect.DeepEqual(fast(data), slow(data)) {
			t.Fatal("حجب الاختصار نتيجة أو إشارة تغطية")
		}
	})
}

func TestShortContext(t *testing.T) {
	e := Default()
	for _, s := range []string{"password='qxvj'", "passwd=QXJVP", "pwd=kwvzx", "Cookie: session_id=1111"} {
		if len(e([]byte(s))) != 1 {
			t.Error("فقدان إسناد مستقل")
		}
	}
	for _, s := range []string{"password='abcd'", "password='none'", "pwd=value", "password=local.field", "password='aaaa'", "var password=alias;", "session_id: 1111"} {
		if len(e([]byte(s))) != 0 {
			t.Error("تنبيه بلا قرينة كافية")
		}
	}
}

func TestBoundaryContinuity(t *testing.T) {
	data := append(bytes.Repeat([]byte{' '}, 32766), []byte("ghp_"+sample+"\n'ghp_' +\n '"+sample+"'")...)
	r, err := Default().ScanSource(bytes.NewReader(data), "")
	if err != nil || len(r.Findings) != 2 || r.Findings[0].Line != 1 || r.Findings[1].Line != 2 {
		t.Fatal("فقدان موضع على حد القراءة أو عند ضم الأسطر")
	}
}
