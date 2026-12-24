package findings

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// يلزم تجديد بصمة السياسة بعد مراجعة أي تعديل على مسارات الكشف والاستبعاد.
func TestPolicyRevision(t *testing.T) {
	h := sha256.New()
	for _, dir := range []string{"detectors", "discovery", "gitscan", "scan", "findings"} {
		files, err := filepath.Glob(filepath.Join("..", dir, "*.go"))
		if err != nil || len(files) == 0 {
			t.Fatal("تعذرت قراءة السياسة")
		}
		for _, path := range files {
			if strings.HasSuffix(path, "_test.go") || filepath.Base(path) == "revision.go" {
				continue
			}
			b, err := os.ReadFile(path)
			if err != nil {
				t.Fatal("تعذرت قراءة السياسة")
			}
			fmt.Fprintf(h, "%s/%s\x00%s\x00", dir, filepath.Base(path), bytes.ReplaceAll(b, []byte("\r\n"), []byte("\n")))
		}
	}
	if id := fmt.Sprintf("%x", h.Sum(nil)); id != policyRevision {
		t.Fatalf("راجِع سياسة التغطية وجدّد بصمتها %s", id)
	}
}
