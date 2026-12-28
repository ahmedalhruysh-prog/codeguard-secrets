package detectors

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestMetadataAndSecrets(t *testing.T) {
	e := Default()
	h := strings.Repeat("0123abcd", 4)
	for i, v := range []string{"job_id=" + sample, "AC" + h, "account_sid=AC" + h, "TWILIO_ACCOUNT_SID=AC" + h, "https://user@host.invalid", "https://host.invalid:8080", "https://user:$PASSWORD@host.invalid", "key=" + h, "aws_secret_key=process.env.KEY"} {
		if len(e([]byte(v))) != 0 {
			t.Errorf("إنذار غير متوقع %d", i)
		}
	}
	for i, v := range []string{"job_id=ghp_" + sample, "job_id=" + sample + sample, "job_id=" + sample + "-" + sample, "job_id=" + sample + " + suffix", "private_job_id=" + sample, "object_id=" + sample + sample, "public_nonce=" + sample + sample, "job_id=" + base64.StdEncoding.EncodeToString([]byte("ghp_"+sample)), "TWILIO_AUTH_TOKEN=" + h, "Authorization: Bearer AC" + h, "https://user:abc@host.invalid", "aws_secret_key=abcf120943", "key=\"" + sample[:32] + "\"", "seECret_value='" + base64.StdEncoding.EncodeToString([]byte("synthetic phrase with several different words")) + "'"} {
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
