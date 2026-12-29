package detectors

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestMetadataAndSecrets(t *testing.T) {
	e := Default()
	h := strings.Repeat("0123abcd", 4)
	for i, v := range []string{
		"AC" + h,
		"account_sid=AC" + h,
		"TWILIO_ACCOUNT_SID=AC" + h,
		"https://user@host.invalid",
		"https://host.invalid:8080",
		"https://user:$PASSWORD@host.invalid",
		"key=" + h,
		"aws_secret_key=process.env.KEY",
	} {
		if len(e([]byte(v))) != 0 {
			t.Errorf("إنذار غير متوقع %d", i)
		}
	}
	for i, v := range []string{
		"job_id=ghp_" + sample,
		"job_id=" + sample + sample,
		"job_id=" + sample + "-" + sample,
		"job_id=" + sample + " + suffix",
		"private_job_id=" + sample,
		"object_id=" + sample + sample,
		"public_nonce=" + sample + sample,
		"job_id=" + base64.StdEncoding.EncodeToString([]byte("ghp_"+sample)),
		"TWILIO_AUTH_TOKEN=" + h,
		"Authorization: Bearer AC" + h,
		"https://user:abc@host.invalid",
		"aws_secret_key=abcf120943",
		"key=\"" + sample[:32] + "\"",
		"seECret_value='" + base64.StdEncoding.EncodeToString([]byte("synthetic phrase with several different words")) + "'",
	} {
		if len(e([]byte(v))) == 0 {
			t.Errorf("فقدان إشارة %d", i)
		}
	}
}

func TestWhitespaceGate(t *testing.T) {
	for i := 0; i < 80; i++ {
		pad := strings.Repeat(" ", i)
		for _, s := range []string{"password=test77", "ghp_" + sample, "Basic dXNlcjph"} {
			if !candidate([]byte(pad + s + pad)) {
				t.Fatal("حجب مرشح بعد الفراغات")
			}
		}
	}
}

func TestProviderBoundariesAndRoles(t *testing.T) {
	engine := Default()
	for _, tc := range []struct {
		rule, prefix string
		size         int
	}{
		{"shopify-token", "shpat_", 32}, {"mailgun-legacy", "key-", 32}, {"twilio-key-sid", "SK", 32}, {"square-secret", "sq0csp-", 43}, {"linear-key", "lin_api_", 40},
	} {
		for _, delta := range []int{-1, 0, 1} {
			hits := engine([]byte(tc.prefix + strings.Repeat("c", tc.size+delta)))
			detected := false
			for _, hit := range hits {
				detected = detected || hit.Rule == tc.rule
			}
			if detected != (delta == 0) {
				t.Errorf("حدود غير صحيحة %s %d", tc.rule, delta)
			}
		}
	}
	for _, prefix := range []string{"http://", "https://"} {
		hits := engine([]byte(prefix + "user:" + sample + "@example.invalid"))
		if len(hits) != 1 || hits[0].Rule != "http-userinfo" {
			t.Error("تصنيف اعتماد رابط غير صحيح")
		}
	}
}

func TestWeakEntropyBand(t *testing.T) {
	v := sample[:20] + sample[:16]
	if h := Entropy([]byte(v)); h < 4 || h >= 4.55 {
		t.Fatal("خارج نطاق اختبار الثقة")
	}
	e := Default()
	for _, field := range []string{"job_id", "object_id", "public_nonce"} {
		hits := e([]byte(field + "=" + v))
		if len(hits) != 1 || hits[0].Rule != "high-entropy" || hits[0].Confidence != "low" {
			t.Fatal("فقدان دليل ضعيف")
		}
		hits = e([]byte(field + "=ghp_" + sample))
		if len(hits) != 1 || hits[0].Rule != "github-token" || hits[0].Confidence == "low" {
			t.Fatal("خفض ثقة قاعدة متخصصة")
		}
	}
	if len(RuleIDs()) != 54 {
		t.Fatal("تغير عدد القواعد")
	}
}
