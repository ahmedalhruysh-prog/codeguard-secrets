package config

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestInvalid(t *testing.T) {
	for _, tail := range []string{`"version":"config-1"`, `"Workers":1`, `"workers":0`, `"workers":null`, `"workers":2,"wor\u006bers":3`, `"format":"=SUM()"`, `"format":"<script>"`, `"disabledRules":["fake"]`, `"disabledRules":["high-entropy","high-entropy"]`, `"disabledRules":[{}]`, `"maxNew":-1`, `"profile":"custom"`, `"maxFiles":100001`, `"store":"../"`, `"mode":"git"}{`, `"mode":` + strings.Repeat("[", 70000)} {
		if _, e := Parse([]byte(`{"version":"config-1",` + tail + "}")); e == nil {
			t.Fatal("قبول إعدادات خطرة")
		}
	}
}
func FuzzConfig(f *testing.F) {
	f.Add([]byte(`{"version":"config-1"}`))
	f.Add([]byte(`{"version":"config-1","workers":1,"workers":2}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		c, e := Parse(b)
		if e == nil && (!json.Valid(b) || !c.Valid()) {
			t.Fatal("خطأ في التحقق")
		}
	})
}
