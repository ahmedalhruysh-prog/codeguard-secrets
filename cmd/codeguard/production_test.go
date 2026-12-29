package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/ahmedalhruysh-prog/codeguard-secrets/scan"
)

func TestPartialLongLine(t *testing.T) {
	var out, diag bytes.Buffer
	const marker = "synthetic-sensitive-98234"
	input := "password=" + marker + "\npassword=" + marker + strings.Repeat("z", scan.MaxLine+1)
	status := run([]string{"scan", "-"}, strings.NewReader(input), &out, &diag, nil)
	var doc struct {
		Version, Reason string
		Complete        bool
		Findings        []scan.Finding
	}
	if status != 2 || json.Unmarshal(out.Bytes(), &doc) != nil || doc.Version != "partial-2" || doc.Reason != "read" || doc.Complete || len(doc.Findings) != 1 || doc.Findings[0].Line != 1 || strings.Contains(out.String()+diag.String(), marker) {
		t.Fatal("فقدان نتائج سابقة أو قبول السطر المبتور")
	}
}
