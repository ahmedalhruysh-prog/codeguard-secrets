package detectors

import (
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/ahmedalhruysh-prog/codeguard-secrets/scan"
)

func TestDistinctValues(t *testing.T) {
	engine := Default()
	for _, id := range []string{"github-token", "credential-assignment"} {
		run := func(x, y string) scan.Report {
			prefix := "password="
			if id == "github-token" {
				prefix = "ghp_"
			}
			a, b := prefix+x, prefix+y
			encoded := base64.StdEncoding.EncodeToString([]byte(a))
			report, err := engine.ScanSource(strings.NewReader(strings.Join([]string{a, b, a, encoded}, " ")), "")
			if err != nil || report.Limits != 0 {
				t.Fatal("فشل التحليل")
			}
			return report
		}
		one := run(sample, sample)
		two := run(sample, strings.Repeat("Z9", 18))
		changed := run(strings.Repeat("Y8", 18), strings.Repeat("Q4", 18))
		if len(one.Findings) != 1 || len(two.Findings) != 2 || len(changed.Findings) != 2 {
			t.Fatal("إزالة التكرار غير صحيحة")
		}
		if two.Findings[0].Fingerprint == two.Findings[1].Fingerprint {
			t.Fatal("تطابق بصمتين مختلفتين")
		}
		for i, f := range two.Findings {
			if f.Rule != id || f.Fingerprint != changed.Findings[i].Fingerprint {
				t.Fatal("اعتمدت البصمة على القيمة")
			}
		}
	}
}

func TestShortAndFragmented(t *testing.T) {
	engine := Default()
	for i, tc := range []struct{ input, id string }{
		{"pwd='kZ84wY'", "credential-assignment"},
		{"PASSWORD=K3mn82", "credential-assignment"},
		{"password='abcde'", ""},
		{"password=object", ""},
		{"session_id=" + sample[:28], ""},
		{"session_id=" + sample, "high-entropy"},
		{"session=" + sample[:28], "high-entropy"},
		{"token='ghp_' + '" + sample + "'", "github-token"},
		{"-----BEGIN OPENSSH PRIVATE KEY-----\nYWJj\n-----END OPENSSH PRIVATE KEY-----", "ssh-private-key"},
		{"password =\n 'A4t1Mw'", ""},
		{"'ghp_' +\n 'abcdef'", ""},
		{"password='abc' + variable + 'def'", ""},
	} {
		r, err := engine.ScanSource(strings.NewReader(tc.input), "")
		if err != nil || tc.id == "" && len(r.Findings) != 0 || tc.id != "" && (len(r.Findings) != 1 || r.Findings[0].Rule != tc.id) {
			t.Fatalf("نتيجة غير متوقعة للحالة %d", i)
		}
	}
}

func TestCoverageLimits(t *testing.T) {
	e := Default()
	enc := func(value string) string { return hex.EncodeToString([]byte(value)) }
	for i, tc := range []struct {
		line string
		want scan.Limits
	}{
		{strings.Repeat("password=aB3xyz12 ", 64), 0},
		{strings.Repeat("password=aB3xyz12 ", 65), scan.MatchLimit},
		{strings.Repeat("zzzzzzzzzzzzzzzz ", 32), 0},
		{strings.Repeat("zzzzzzzzzzzzzzzz ", 33), scan.DecodeLimit},
		{strings.Repeat("zzzzzzzzzzzzzzzz ", 65), scan.DecodeLimit | scan.MatchLimit},
		{strings.Repeat("A", 4096), 0},
		{strings.Repeat("A", 4100), scan.DecodeLimit},
		{strings.Repeat(strings.Repeat("Z", 4096)+" ", 3), scan.DecodeLimit},
		{enc(enc(enc("ghp_" + sample))), scan.DecodeLimit},
		{strings.Repeat("A", scan.MaxLine), scan.DecodeLimit},
	} {
		r, err := e.ScanSource(strings.NewReader(tc.line), "")
		if err != nil || r.Limits != tc.want {
			t.Fatalf("إشارة التغطية %d بدلاً من %d للحالة %d", r.Limits, tc.want, i)
		}
	}
	if _, err := e.ScanSource(strings.NewReader(strings.Repeat("x", scan.MaxLine+1)), ""); err == nil {
		t.Fatal("قُبل سطر مفرط الطول")
	}
}

func FuzzRepeatAndEncoding(f *testing.F) {
	e := Default()
	f.Add([]byte("multi"))
	f.Add([]byte{0, 255, 0})
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1024 {
			t.Skip()
		}
		str := hex.EncodeToString(data)
		if len(str) < 36 {
			str += sample
		}
		raw := "ghp_" + str[:36]
		encoded := base64.StdEncoding.EncodeToString([]byte(raw))
		r, err := e.ScanSource(strings.NewReader(raw+" "+encoded+" "+raw), "")
		if err != nil || len(r.Findings) != 1 || r.Findings[0].Rule != "github-token" {
			t.Fatal("تكرار أو فقدان نتيجة")
		}
	})
}
