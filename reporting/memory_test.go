package reporting

import (
	"io"
	"runtime"
	"testing"

	"github.com/ahmedalhruysh-prog/codeguard-secrets/config"
)

// نقيس إجمالي تخصيصات عملية ترميز واحدة بعد إنشاء العينة، بما فيها النسخ المؤقتة.
func TestRenderBudget(t *testing.T) {
	for _, format := range formats {
		t.Run(format, func(t *testing.T) {
			c := config.Defaults()
			c.Format = format
			r := sample(10000)
			for i, g := range r.Groups {
				g.Locations[0].File = i + 1
				g.Locations[0].Exception = 1
			}
			r.Active = 0
			r.Suppressed = r.Occurrences
			var before, after runtime.MemStats
			runtime.GC()
			runtime.ReadMemStats(&before)
			code, e := Write(io.Discard, r, c, 0)
			runtime.ReadMemStats(&after)
			runtime.KeepAlive(r)
			delta := after.TotalAlloc - before.TotalAlloc
			t.Logf("التخصيص التراكمي %d بايت", delta)
			if code != 0 || e != nil || delta > 48<<20 {
				t.Fatal("تجاوز ميزانية التوليد")
			}
		})
	}
}
