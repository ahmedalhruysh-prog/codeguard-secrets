package main

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/ahmedalhruysh-prog/codeguard-secrets/detectors"
	"github.com/ahmedalhruysh-prog/codeguard-secrets/findings"
	"io"
	"strings"
	"testing"
	"time"
)

func sampleReport() findings.Report {
	r := findings.Report{Version: "findings-2", Complete: true}
	for i := 0; i < 100; i++ {
		g := findings.Group{SecretID: strings.Repeat("a", 64)}
		for j := 0; j < 40; j++ {
			g.Locations = append(g.Locations, findings.Location{Line: j + 1, LocationID: g.SecretID, FileToken: g.SecretID})
		}
		r.Groups = append(r.Groups, g)
	}
	return r
}
func BenchmarkBaselineWire(b *testing.B) {
	r := sampleReport()
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if err := writeManaged(io.Discard, r); err != nil {
			b.Fatal(err)
		}
	}
}
func TestWire(t *testing.T) {
	r := sampleReport()
	r.Groups[0].Locations = append(r.Groups[0].Locations, r.Groups[1].Locations...)
	var a, z bytes.Buffer
	if json.NewEncoder(&a).Encode(r) != nil || writeManaged(&z, r) != nil || !bytes.Equal(a.Bytes(), z.Bytes()) {
		t.Fatal("تغيّر ترميز التقرير")
	}
}
func TestPartialStream(t *testing.T) {
	for _, tc := range []struct{ flag, val string }{{"--max-findings", "1"}, {"--max-total-size", "33"}} {
		var out, err bytes.Buffer
		code := run([]string{"scan", tc.flag, tc.val, "-"}, strings.NewReader(strings.Repeat("password=synthetic-canary\n", 5)), &out, &err, detectors.Default())
		if code != 2 || !strings.Contains(out.String(), `"complete":false`) || strings.Count(out.String(), `"fingerprint"`) != 1 || strings.Contains(out.String()+err.String(), "canary") {
			t.Fatal("فقدان نتيجة جزئية أو قبول سطر مبتور")
		}
	}
}

type cancelledStream struct {
	context.Context
	cancel context.CancelFunc
	sent   bool
}

func (r *cancelledStream) Read(p []byte) (int, error) {
	if r.sent {
		r.cancel()
		return 0, context.Canceled
	}
	r.sent = true
	return copy(p, "password=synthetic-canary\n"), nil
}
func TestCancelledStream(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	src := &cancelledStream{Context: ctx, cancel: cancel}
	r, err := collectStream(src, "", detectors.Default(), 10)
	if err == nil || len(r.Findings) != 1 {
		t.Fatal("فقدان نتيجة سابقة للإلغاء")
	}
}

func TestClockBudget(t *testing.T) {
	for _, n := range []int{0, 1, 99, 100, 10000, 499999, 500000, 1000000} {
		d := time.Duration(n)
		want := d
		if n < 100 {
			want = 0
		}
		if clockBudget(d, "windows") != want || clockBudget(d, "linux") != d {
			t.Fatal("تغيّرت مهلة يمكن تمثيلها")
		}
	}
}
