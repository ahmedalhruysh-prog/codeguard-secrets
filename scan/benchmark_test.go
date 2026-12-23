package scan_test

import (
	"bytes"
	"io"
	"os"
	"testing"

	"github.com/ahmedalhruysh-prog/codeguard-secrets/detectors"
	"github.com/ahmedalhruysh-prog/codeguard-secrets/scan"
)

func BenchmarkScan(b *testing.B) {
	engine := scan.Lines{detectors.Assignment{}}
	for _, tc := range []struct {
		name, line  string
		count, want int
	}{
		{"Positive", "password=synthetic-canary\n", 1, 1},
		{"Negative", "username=synthetic-canary\n", 1, 0},
		{"LargeFile", string(bytes.Repeat([]byte("func example() { return }\n"), 64)) + "password=synthetic-canary\n", 8192, 8192},
	} {
		b.Run(tc.name, func(b *testing.B) {
			data := bytes.Repeat([]byte(tc.line), tc.count)
			r := bytes.NewReader(data)
			var input io.ReadSeeker = r
			if tc.count > 1 {
				file, err := os.CreateTemp(b.TempDir(), "sample")
				if err != nil {
					b.Fatal("تعذّر تجهيز الملف")
				}
				defer file.Close()
				if _, err = file.Write(data); err != nil {
					b.Fatal("تعذرت الكتابة")
				}
				input = file
			}
			b.SetBytes(int64(len(data)))
			b.ReportAllocs()
			for b.Loop() {
				if _, err := input.Seek(0, 0); err != nil {
					b.Fatal("تعذّر الرجوع لبداية الملف")
				}
				report, err := engine.Scan(input)
				if err != nil || len(report.Findings) != tc.want {
					b.Fatal("نتيجة غير متوقعة")
				}
			}
		})
	}
}
