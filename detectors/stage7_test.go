package detectors

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func TestProviderEvidence(t *testing.T) {
	cases := map[string]string{
		"digitalocean-token": "dop_v1_" + strings.Repeat("af17", 16),
		"docker-token":       "dckr_pat_" + sample,
		"npm-token":          "npm_" + sample,
		"pypi-token":         "pypi-AgEI" + sample,
		"anthropic-key":      "sk-ant-api03-" + sample,
		"huggingface-token":  "hf_" + sample,
		"groq-key":           "gsk_" + sample,
		"sendgrid-key":       "SG." + sample[:22] + "." + sample + sample[:7],
		"telegram-token":     "https://api.invalid/bot12345678:" + sample[:35],
		"vault-token":        "hvs." + sample,
	}
	keys := map[string]string{
		"cloudflare-token": "CLOUDFLARE_API_TOKEN", "oracle-token": "OCI_AUTH_TOKEN", "alibaba-secret": "ALIBABA_CLOUD_ACCESS_KEY_SECRET",
		"bitbucket-token": "BITBUCKET_ACCESS_TOKEN", "atlassian-token": "ATLASSIAN_API_TOKEN", "gemini-key": "GEMINI_API_KEY",
		"cohere-key": "COHERE_API_KEY", "mistral-key": "MISTRAL_API_KEY", "paypal-secret": "PAYPAL_CLIENT_SECRET",
		"twilio-token": "TWILIO_AUTH_TOKEN", "mailgun-key": "MAILGUN_API_KEY", "discord-token": "DISCORD_BOT_TOKEN",
		"kubernetes-token": "KUBE_BEARER_TOKEN", "elastic-key": "ELASTICSEARCH_API_KEY",
	}
	engine := Default()
	for _, r := range providerRules() {
		t.Run(r.ID, func(t *testing.T) {
			pos := cases[r.ID]
			if len(pos) < 10 && !Contextual(r.ID) {
				t.Fatal("عينة مفقودة")
			}
			neg := ""
			if k, ok := keys[r.ID]; ok {
				pos = k + "=" + sample
				neg = k + "=process.env.EXTERNAL_TOKEN"
			} else {
				neg = pos[:len(pos)-20]
			}
			hits := engine([]byte("# مثال sample test " + pos))
			if len(hits) != 1 || hits[0].Rule != r.ID {
				t.Error("تصنيف خاطئ أو مكرر")
			}
			for _, hit := range engine([]byte(neg)) {
				if hit.Rule == r.ID {
					t.Error("تصنيف مدخل سلبي")
				}
			}
		})
	}
}

func TestContextAndEscape(t *testing.T) {
	engine := Managed([32]byte{1})
	raw := "ghp_" + sample
	plain := engine([]byte(raw))
	for i, v := range []string{"gh%70_" + sample, `gh\u0070_` + sample, base64.RawURLEncoding.EncodeToString([]byte("gh%70_" + sample)), "gh%2570_" + sample} {
		hits := engine([]byte(v))
		b, err := json.Marshal(hits)
		if err != nil || strings.Contains(string(b), sample) || strings.Contains(string(b), v) || len(hits) != 1 || hits[0].Proof.ID != plain[0].Proof.ID {
			t.Errorf("ترميز أو تسريب %d", i)
		}
	}
	for i, input := range []string{"password='7192'", "<password>q2X7</password>", "session=" + sample[:21], "key=ya29." + sample[:15], "password: &str = \"4629\""} {
		if len(engine([]byte(input))) == 0 {
			t.Errorf("لم يُكتشف السياق %d", i)
		}
	}
	for i, input := range []string{"password=process.env.USER_PASSWORD", "password=var.app_password", "checksum=" + strings.Repeat("a51c", 16), "session_id=" + strings.Repeat("aC12", 8)} {
		if len(engine([]byte(input))) > 0 {
			t.Errorf("إنذار زائد %d", i)
		}
	}
	for i, input := range []string{"x='ghp_' +\n '" + sample + "'", "- name: PASSWORD\n  value: '3261'", "password: |\n  " + sample} {
		report, err := engine.ScanSource(strings.NewReader(input), "a")
		if err != nil || len(report.Findings) != 1 || report.Findings[0].Line != min(i+1, 2) {
			t.Errorf("سياق الأسطر %d", i)
		}
	}
}

func FuzzEscapes(f *testing.F) {
	f.Add("gh%2570_" + sample)
	f.Add(`\uD800%ff`)
	engine := Default()
	f.Fuzz(func(t *testing.T, s string) {
		if len(s) > 8192 {
			return
		}
		a, _ := json.Marshal(engine([]byte(s)))
		b, _ := json.Marshal(engine([]byte(s)))
		if string(a) != string(b) {
			t.Fatal("نتيجة غير حتمية")
		}
	})
}

func TestProviderAliasAndLimits(t *testing.T) {
	engine := Default()
	hits := engine([]byte("CO_API_KEY=" + sample))
	if len(hits) != 1 || hits[0].Rule != "cohere-key" {
		t.Fatal("اسم الاعتماد المختصر")
	}
	for _, v := range []string{"gh%252570_" + sample, strings.Repeat("%41", 1500), strings.Repeat(" 'aaa' +\n", 6) + " 'end'"} {
		report, _ := engine.ScanSource(strings.NewReader(v), "a")
		if report.Limits == 0 {
			t.Error("تغطية ناقصة بلا تحذير")
		}
	}
	for _, hit := range Selected([32]byte{}, []string{"anthropic-key"})([]byte("sk-ant-api03-" + sample)) {
		if hit.Rule == "anthropic-key" || hit.Rule == "openai-key" {
			t.Error("إعادة تصنيف رمز مزود معطل")
		}
	}
}
