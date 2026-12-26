package main

import (
	"bytes"
	"flag"
	"testing"
)

// ينشئ flag قيمة صفرية عند طباعة الاستخدام بعد رفض الوسائط المكررة.
func TestOnceFlagUsage(t *testing.T) {
	var out bytes.Buffer
	f := flag.NewFlagSet("policy", flag.ContinueOnError)
	f.SetOutput(&out)
	opt := f.String("policy", "strict", "")
	f.VisitAll(func(x *flag.Flag) { x.Value = &onceFlag{Value: x.Value} })
	err := f.Parse([]string{"--policy", "strict", "--policy", "permissive"})
	if err == nil || *opt != "strict" || bytes.Contains(out.Bytes(), []byte("panic calling String")) {
		t.Fatal("خلل عرض استخدام الخيار المكرر")
	}
}
