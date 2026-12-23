package detectors

import (
	"encoding/base64"
	"testing"
)

func TestEntropyAssignmentContext(t *testing.T) {
	e := Default()
	// نستخدم القيمة نفسها في سياقات مختلفة لعزل أثر اسم الحقل.
	v := sample[:26] + sample[:10]
	if h := Entropy([]byte(v)); h < 4.55 || h >= 5 {
		t.Fatal("العينة خارج نطاق الاختبار")
	}
	for i, field := range []string{"example_config", "sample-data", "fixtureValue", "MOCK_SETTINGS", "demo_payload"} {
		for j, format := range []string{field + "=" + v, "\"" + field + "\": \"" + v + "\"", "const " + field + " = '" + v + "';"} {
			if len(e([]byte(format))) != 0 {
				t.Fatalf("إنذار غير متوقع للحقل %d والصيغة %d", i, j)
			}
		}
	}
	for i, field := range []string{"example", "sample", "config", "example_config_secret", "sample_config_token_hint", "private_example_config", "production_config", "vault", "example_config_backup"} {
		hits := e([]byte(field + "=" + v))
		if len(hits) != 1 {
			t.Fatalf("حجب قيمة في السياق %d", i)
		}
	}
	for i, value := range []string{sample, v + "-_" + v[:4], v + ".suffix"} {
		if hits := e([]byte("example_config=" + value)); len(hits) != 1 || hits[0].Rule != "high-entropy" {
			t.Fatalf("حجب مرشح قوي أو مركب %d", i)
		}
	}
	token := "ghp_" + sample
	for i, value := range []string{token, base64.StdEncoding.EncodeToString([]byte(token))} {
		hits := e([]byte("sample_config=" + v + "; example_config=" + value))
		if len(hits) != 1 || hits[0].Rule != "github-token" {
			t.Fatalf("حجب تصنيف متخصص %d", i)
		}
	}
}
