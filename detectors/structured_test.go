package detectors

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func TestStructuredEvidence(t *testing.T) {
	engine := Default()
	h := strings.Repeat("Ab09", 8)
	b64 := base64.StdEncoding.EncodeToString
	for id, v := range map[string]string{
		"twilio-key-sid": "SK" + h, "shopify-token": "shpat_" + h, "mailgun-legacy": "key-" + h, "square-secret": "sq0csp-" + strings.Repeat("z", 43), "linear-key": "lin_api_" + sample + "ABCD",
		"basic-auth": "Basic " + b64([]byte("a:111111111")),
	} {
		t.Run(id, func(t *testing.T) {
			for _, s := range []string{v, "object_id=" + v, b64([]byte(v))} {
				found := false
				for _, hit := range engine([]byte(s)) {
					found = found || hit.Rule == id
				}
				if !found {
					t.Error("فاتت بنية صالحة")
				}
			}
			for _, s := range []string{v + "x", "x" + v, v[:6], "Basic " + b64([]byte("no separator"))} {
				for _, hit := range engine([]byte(s)) {
					if hit.Rule == id {
						t.Error("قبل بنية غير صالحة")
					}
				}
			}
		})
	}
	for _, s := range []string{"public label bearer abc123456", "object_id=" + sample, "public_nonce=" + sample, "job_id=" + sample, "object_id=" + sample + sample[:13], "object_id=" + sample + sample[:14]} {
		if hits := engine([]byte(s)); len(hits) != 1 || hits[0].Confidence != "low" {
			t.Error("يجب إبقاء المؤشر الملتبس بثقة منخفضة")
		}
	}
	for _, s := range []string{"Authorization: Bearer abc123456", "object_id=ghp_" + sample, "public_nonce=ghp_" + sample, "private_object_id=" + sample, "public label Bearer " + sample} {
		if len(engine([]byte(s))) == 0 {
			t.Error("حجب اعتماداً محتملاً")
		}
	}
}

func TestBasicProtocolAndPrivacy(t *testing.T) {
	engine := Default()
	for _, n := range []int{1, 2, 3, 63, 382} {
		raw := "u:" + strings.Repeat("7", n)
		for _, encoding := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding} {
			v := encoding.EncodeToString([]byte(raw))
			line := "Proxy-Authorization: BASIC\t" + v
			results := engine([]byte(line))
			if len(results) != 1 || results[0].Rule != "basic-auth" {
				t.Fatalf("فشل تحليل الترويسة عند طول %d", n)
			}
			wire, err := json.Marshal(results)
			if err != nil || strings.Contains(string(wire), raw) || strings.Contains(string(wire), v) {
				t.Fatal("تسرب محتوى المصادقة")
			}
		}
	}
	for _, raw := range []string{"u:", "u:\x00", "u:x\n", "u:" + strings.Repeat("a", 385)} {
		if validBasic([]byte(base64.StdEncoding.EncodeToString([]byte(raw)))) {
			t.Error("قُبل محتوى خارج الحدود")
		}
	}
}

func TestProviderArbitration(t *testing.T) {
	engine := Default()
	for _, prefix := range []string{"shpat_", "shpca_", "shppa_", "shpss_"} {
		v := prefix + strings.Repeat("ab09", 8)
		hits := engine([]byte("Bearer " + v + " " + v))
		if len(hits) != 1 || hits[0].Rule != "shopify-token" {
			t.Error("تداخل التصنيف أو التكرار")
		}
	}
	v := "SK" + strings.Repeat("1234", 8)
	hits := engine([]byte(v))
	if len(hits) != 1 || hits[0].Severity != "low" || hits[0].Confidence != "low" {
		t.Fatal("التباس المعرّف بالسر")
	}
	if hits = engine([]byte("Authorization: Bearer " + v)); len(hits) != 1 || hits[0].Rule != "bearer-token" {
		t.Fatal("حجب دليل المصادقة")
	}
}
