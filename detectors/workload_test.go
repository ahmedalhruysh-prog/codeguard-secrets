package detectors

import (
	"bytes"
	"testing"
)

func BenchmarkReview(b *testing.B) {
	for _, line := range []string{"ordinary words\n", "normal source line"} {
		label := "clean"
		if line[0] == 'n' {
			label = "project"
		}
		b.Run(label, func(b *testing.B) {
			data := bytes.Repeat([]byte(line+string(bytes.Repeat([]byte(" "), 63-len(line)))+"\n"), 16384)
			a := Default()
			b.SetBytes(int64(len(data)))
			b.ReportAllocs()
			for b.Loop() {
				if _, err := a.ScanSource(bytes.NewReader(data), ""); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
