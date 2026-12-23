package detectors

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
)

const sample = "aZ7tRx2nVE0mLP6Qk9dW4Yj8Fc3bU5HgSi1o"

func TestCatalog(t *testing.T) {
	cases := map[string]string{
		"aws-access-key":        "AKIA" + strings.Repeat("Q7", 8),
		"aws-secret-key":        "AWS_SECRET_ACCESS_KEY=" + sample + "qwe1",
		"azure-storage":         "AccountKey=" + sample + sample + "==",
		"azure-client-secret":   "AZURE_CLIENT_SECRET=" + sample,
		"azure-sas":             "https://blob.invalid/?sv=2020&sig=" + sample,
		"google-api-key":        "KKK AIza" + sample[:35],
		"google-oauth":          "ya29." + sample,
		"firebase-key":          "firebase_api_key=AIza" + sample[:35],
		"firebase-messaging":    "AAAA01234567:" + sample + sample,
		"github-token":          "token=ghp_" + sample,
		"gitlab-token":          "glpat-" + sample,
		"openai-key":            "api_key=sk-proj-" + sample,
		"stripe-key":            "sk_live_" + sample,
		"slack-token":           "xoxb-123456789-" + sample,
		"slack-webhook":         "https://hooks.slack.com/services/T000000/B111111/" + sample,
		"jwt":                   "Bearer eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0." + sample,
		"private-key":           "-----BEGIN RSA PRIVATE KEY-----",
		"ssh-private-key":       "-----BEGIN OPENSSH PRIVATE KEY-----",
		"database-uri":          "postgresql://user:" + sample + "@db.invalid/test",
		"database-dsn":          "Server=db.invalid;User Id=test;Password=" + sample + ";",
		"bearer-token":          "Authorization: Bearer " + sample,
		"credential-assignment": "كلمة_المرور = '" + sample + "'",
		"high-entropy":          "vault_material=" + sample,
	}
	engine := Default()
	for _, r := range builtins() {
		if cases[r.ID] == "" {
			t.Error("قاعدة بلا عينة", r.ID)
		}
	}
	for id, line := range cases {
		t.Run(id, func(t *testing.T) {
			hits := engine([]byte(line))
			if len(hits) != 1 || hits[0].Rule != id {
				t.Errorf("تصنيف غير متوقع، عدد النتائج %d", len(hits))
			}
		})
	}
}

func TestScoringAndNoise(t *testing.T) {
	engine := Default()
	for _, line := range []string{"password=${VARIABLE}", "api_key=YOUR_API_KEY", "password=changeme", "password=process.env.PASSWORD", "api_key=sk_test_" + sample, "checksum=" + sample, "commit=" + sample, "password=**********", "-----BEGIN PUBLIC KEY-----", "token=example123"} {
		if len(engine([]byte(line))) != 0 {
			t.Error("تنبيه على قيمة تجريبية أو مرجع")
		}
	}
	if Entropy(nil) != 0 || Entropy([]byte("aaaa")) != 0 || Entropy([]byte("abab")) != 1 || Entropy([]byte("abcd")) != 2 {
		t.Fatal("خطأ في حساب الإنتروبيا")
	}
	for text, want := range map[string]string{"example password=localdata": "low", "password=localdata": "medium", "password=" + sample: "high"} {
		m := engine([]byte(text))
		if len(m) != 1 || m[0].Confidence != want {
			t.Fatal("تقدير الثقة غير صحيح")
		}
	}
}

func TestEncodingAndDedup(t *testing.T) {
	e := Default()
	token := "ghp_" + sample
	enc := base64.StdEncoding.EncodeToString([]byte(token))
	for _, v := range []string{enc, base64.RawURLEncoding.EncodeToString([]byte(token)), hex.EncodeToString([]byte(token)), hex.EncodeToString([]byte(enc))} {
		line := "secret=" + v
		hits := e([]byte(line))
		if len(hits) != 1 || hits[0].Rule != "github-token" {
			t.Fatal("إخفاق كشف الترميز")
		}
		r, err := e.ScanSource(strings.NewReader(line+" "+token+" "+token+"\n"+token), "")
		wire, _ := json.Marshal(r)
		if err != nil || len(r.Findings) != 2 || bytes.Contains(wire, []byte(sample)) || bytes.Contains(wire, []byte(v)) {
			t.Fatal("تكرار أو تسريب")
		}
	}
	triple := hex.EncodeToString([]byte(hex.EncodeToString([]byte(enc))))
	for _, hit := range e([]byte(triple)) {
		if hit.Rule == "github-token" {
			t.Fatal("تجاوز عمق الفك")
		}
	}
	a := analysis{budget: decodeBudget, attempts: 32}
	if found, _ := a.decode(bytes.Repeat([]byte("A"), maxEncoded+1), 0); found || a.budget != decodeBudget {
		t.Fatal("تجاوز حد الترميز")
	}
	for range 100 {
		a.decode(bytes.Repeat([]byte("Z"), 1024), 0)
	}
	if a.budget < 0 || a.attempts < 0 {
		t.Fatal("تجاوز الميزانية")
	}
}

func TestCustomRule(t *testing.T) {
	r := Rule{"local-id", "medium", "unit", `UNIT-[0-9]{8}`, 81}
	e, err := New(r)
	if err != nil || len(e([]byte("UNIT-12345678"))) != 1 {
		t.Fatal("إخفاق تسجيل قاعدة")
	}
	if _, err = New(r, r); err == nil {
		t.Fatal("تكرار القاعدة")
	}
	r.Pattern = "["
	if _, err = New(r); err == nil {
		t.Fatal("قبول نمط غير صالح")
	}
}

func FuzzAdvanced(f *testing.F) {
	e := Default()
	f.Add([]byte("KKK AIza" + sample[:35]))
	f.Add([]byte{0, 255, 42})
	f.Add([]byte(hex.EncodeToString([]byte("password=" + sample))))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 32768 {
			t.Skip()
		}
		report, err := e.ScanSource(bytes.NewReader(append([]byte("password="+sample+"\n"), data...)), "")
		wire, _ := json.Marshal(report)
		if err != nil || len(report.Findings) == 0 || bytes.Contains(wire, []byte(sample)) {
			t.Fatal("إخفاق سلامة التقرير")
		}
	})
}

func BenchmarkAdvanced(b *testing.B) {
	e := Default()
	for name, text := range map[string]string{"Clean": "func add(x, y int) int { return x + y }", "Positive": "api_key=ghp_" + sample, "Encoded": base64.StdEncoding.EncodeToString([]byte("token=ghp_" + sample))} {
		b.Run(name, func(b *testing.B) {
			data := []byte(text)
			b.SetBytes(int64(len(data)))
			b.ReportAllocs()
			for b.Loop() {
				e(data)
			}
		})
	}
	data := bytes.Repeat([]byte(strings.Repeat("func add(x, y int) int { return x + y }\n", 32)+"api_key=ghp_"+sample+"\n"), 1024)
	b.Run("Mixed", func(b *testing.B) {
		b.SetBytes(int64(len(data)))
		b.ReportAllocs()
		for b.Loop() {
			r, err := e.ScanSource(bytes.NewReader(data), "")
			if err != nil || len(r.Findings) != 1024 {
				b.Fatal("نتائج غير متوقعة")
			}
		}
	})
}

func TestPublicMaterialAndCalls(t *testing.T) {
	engine := Default()
	for _, line := range []string{"ssh-rsa " + sample, "trace_id=" + sample, "client_id=" + sample, "accessToken: undefined", "password=getPassword()", "comment=" + base64.StdEncoding.EncodeToString([]byte("short ordinary text"))} {
		if len(engine([]byte(line))) != 0 {
			t.Fatal("تنبيه على بيانات عامة أو استدعاء دالة")
		}
	}
	if hits := engine([]byte("password=synthetic-canary gitlab=glpat-" + sample)); len(hits) != 2 {
		t.Fatal("أخفت إزالة التكرار قاعدة مستقلة")
	}
}
