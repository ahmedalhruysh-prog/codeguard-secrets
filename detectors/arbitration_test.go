package detectors

import (
	"encoding/base64"
	"testing"
)

func TestContextCannotHideSecret(t *testing.T) {
	e := Default()
	for i, prefix := range []string{"example", "sample", "mock", "مثال", "mock checksum"} {
		for j, input := range []string{" password='Z3abc'", " vault=" + sample[:23], " " + sample, " token=ghp_" + sample} {
			if i == 4 && j == 2 {
				continue
			}
			if len(e([]byte(prefix+input))) != 1 {
				t.Fatalf("فشل السياق %d والحالة %d", i, j)
			}
		}
	}
}

func TestOverlapAndRanking(t *testing.T) {
	token := "ghp_" + sample
	for _, score := range []int{1, 36, 99} {
		e, err := New(Rule{"broad", "low", "", "ghp_[A-Za-z0-9]+", score})
		if err != nil {
			t.Fatal(err)
		}
		hits := e([]byte("Bearer " + token + " token=" + token))
		if len(hits) != 1 || hits[0].Rule != "github-token" || hits[0].Severity != "high" {
			t.Fatal("حجبت قاعدة عامة تصنيف المزوّد")
		}
	}
	e, err := New(Rule{"weak", "low", "", sample, 36})
	if err != nil {
		t.Fatal(err)
	}
	for i, c := range []struct{ input, rule string }{
		{"password=" + sample, "credential-assignment"},
		{"vault=" + sample, "high-entropy"},
		{"password=" + sample + " Bearer " + sample, "bearer-token"},
		{"Bearer " + sample + " password=" + sample, "bearer-token"},
		{"password=" + sample + " " + base64.StdEncoding.EncodeToString([]byte("Bearer "+sample)), "bearer-token"},
	} {
		hits := e([]byte(c.input))
		if len(hits) != 1 || hits[0].Rule != c.rule {
			t.Fatalf("إخفاق حسم التداخل %d", i)
		}
	}
}

func TestThresholdsAndMetadata(t *testing.T) {
	e := Default()
	for i, c := range []struct{ input, rule string }{
		{"asset_id=" + sample, ""}, {"resourceId=" + sample, ""},
		{"asset_id=123; vault=" + sample[:22], "high-entropy"},
		{"vault=" + sample[:19], ""}, {"vault=" + sample[:20], "high-entropy"},
		{"Authorization: Bearer " + sample[:10], "bearer-token"},
		{"ya29." + sample[:17], "google-oauth"},
		{"password='Abxyz'", "credential-assignment"},
		{"password='abcde'", ""},
		{"password='example_" + sample + "'", "credential-assignment"},
	} {
		hits := e([]byte(c.input))
		if c.rule == "" && len(hits) != 0 || c.rule != "" && (len(hits) != 1 || hits[0].Rule != c.rule) {
			t.Fatalf("إخفاق العتبة %d", i)
		}
	}
}
