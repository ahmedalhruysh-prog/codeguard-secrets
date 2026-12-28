package detectors

import (
	"encoding/base64"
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
	for _, s := range []string{"public label bearer abc123456", "object_id=" + sample, "public_nonce=" + sample} {
		if len(engine([]byte(s))) != 0 {
			t.Error("إنذار لبيانات عامة")
		}
	}
	for _, s := range []string{"Authorization: Bearer abc123456", "object_id=ghp_" + sample, "public_nonce=ghp_" + sample, "private_object_id=" + sample, "public label Bearer " + sample} {
		if len(engine([]byte(s))) == 0 {
			t.Error("حجب اعتماداً محتملاً")
		}
	}
}
