package detectors

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/ahmedalhruysh-prog/codeguard-secrets/scan"
)

func TestReviewContext(t *testing.T) {
	e := Default()
	for i, tc := range []struct{ input, want string }{
		{`password="process.env.CREDENTIAL"`, "credential-assignment"},
		{`token='APP_SECRET'`, "credential-assignment"},
		{"token=APP_SECRET", ""},
		{"password=process.env.CREDENTIAL", ""},
		{"password=object", ""},
		{"pwd=false", ""},
		{"pwd=number", ""},
		{"pwd=Ztwqx", "credential-assignment"},
		{"passwd=qzvjtw", "credential-assignment"},
		{"Cookie: sessionID=aaaa1111", "credential-assignment"},
		{"Set-Cookie: session_id=123456789012345678901234; HttpOnly", "credential-assignment"},
		{"session_id: 123456789012345678901234", ""},
		{"session_id=process.env.SESSION_ID", ""},
		{"X-Request-ID: " + strings.Repeat("12", 18), ""},
		{"token=dckr_pat_" + strings.Repeat("Qz5", 60), "docker-token"},
		{"gsk_" + strings.Repeat("Af8", 60), "groq-key"},
		{"SG." + sample[:22] + "." + sample + sample[:8], "high-entropy"},
		{"gh%70_" + sample + ` \uD83D\uDD10`, "github-token"},
		{`\u0067h%70_` + sample, "github-token"},
	} {
		hits := e([]byte(tc.input))
		if tc.want == "" && len(hits) != 0 || tc.want != "" && (len(hits) != 1 || hits[0].Rule != tc.want) {
			t.Errorf("الحالة %d عدد النتائج %d", i, len(hits))
		}
	}
}
func TestReviewPositions(t *testing.T) {
	e := Managed([32]byte{4})
	long := "glpat-" + strings.Repeat("Ab7", 50)
	for i, tc := range []struct {
		line          string
		count, unique int
	}{
		{long + "A " + long + "B", 2, 2},
		{"ghp_" + sample + "%5F ; gh%70_" + sample, 2, 1},
		{"gh%70_" + sample + " ; ghp_" + sample, 2, 1},
		{"ghp_" + sample + " ; gh%70_" + sample + " ; ghp_" + sample, 3, 1},
		{base64.StdEncoding.EncodeToString([]byte("ghp_"+sample)) + " ; gh%70_" + sample, 2, 1},
	} {
		ids := map[string]bool{}
		hits := e([]byte(tc.line))
		for _, h := range hits {
			if h.Proof != nil {
				ids[h.Proof.ID] = true
			}
		}
		if len(hits) != tc.count || len(ids) != tc.unique {
			t.Errorf("المواضع %d عدد %d هويات %d", i, len(hits), len(ids))
		}
	}
}

func TestAzureLiteralAndReference(t *testing.T) {
	e := Default()
	for _, id := range []string{"AZURE_CLIENT_SECRET", "firebase_secret", "GEMINI_API_KEY"} {
		if len(e([]byte(id+"=process.env.SERVICE_KEY"))) != 0 || len(e([]byte(id+"='process.env.SERVICE_KEY'"))) == 0 {
			t.Error("خلل فصل المرجع عن القيمة", id)
		}
	}
}

func TestReviewDecodeBudget(t *testing.T) {
	e := Managed([32]byte{7})
	for i, input := range []string{
		"password=gh%70_" + sample,
		"password=gh%2570_" + sample,
		`\uD83D\uDD12 ` + "gh%70_" + sample,
		`"gh"+"%70_` + sample + `"`,
	} {
		hits := e([]byte(input))
		if len(hits) != 1 || hits[0].Rule != "github-token" {
			t.Errorf("تداخل الطبقات %d عدد %d", i, len(hits))
		}
	}
	for i, input := range []string{`\ud800 gh%70_` + sample, "%ff gh%70_" + sample, strings.Repeat("%41", 1500) + " ghp_" + sample} {
		report, err := e.ScanSource(strings.NewReader(input), "a")
		if err != nil || report.Limits == 0 || len(report.Findings) != 1 || report.Findings[0].Rule != "github-token" {
			t.Errorf("حفظ الدليل عند نقص التغطية %d", i)
		}
	}
	a := analysis{budget: 4, attempts: 1}
	out, pos := a.unescape([]byte("%41x"), 0, nil)
	if string(out) != "Ax" || len(pos) != 3 || pos[1] != 3 || a.budget != 0 || a.attempts != 0 {
		t.Fatal("ميزانية التحويل أو الإزاحات")
	}
	if output, _ := a.unescape([]byte("%42"), 0, nil); output != nil || a.limits == 0 {
		t.Fatal("تجاوز الميزانية")
	}
}

func TestReviewBoundaries(t *testing.T) {
	e := Default()
	for id, s := range map[string]string{
		"google-api-key": "AIza" + sample, "telegram-token": "12345678:" + sample,
		"aws-secret-key": "AWS_SECRET_ACCESS_KEY=" + sample + "abcdef",
		"azure-storage":  "AccountKey=" + strings.Repeat("b", 90),
		"sendgrid-key":   "SG." + sample[:22] + "." + sample + sample[:8],
	} {
		for _, hit := range e([]byte(s)) {
			if hit.Rule == id {
				t.Error("اقتطاع قيمة", id)
			}
		}
	}
	for _, id := range []string{"TWILIO_AUTH_TOKEN", "CLOUDFLARE_API_TOKEN"} {
		hits := e([]byte(id + "=ghp_" + sample))
		if len(hits) != 1 || hits[0].Rule != "github-token" {
			t.Error("تغليب قرينة الاسم على بنية الرمز", id)
		}
	}
}

func TestEncodedContinuation(t *testing.T) {
	full := "glpat-" + sample
	for _, managed := range []bool{false, true} {
		e := Default()
		if managed {
			e = Managed([32]byte{3})
		}
		for i, tc := range []struct {
			line  string
			count int
		}{
			{full + "%62", 1},
			{full + "%62 " + full + "%63", 2},
			{full + "%62 " + full, 2},
			{full + " " + full + "%62", 2},
			{full + "%20" + full + "%64", 2},
			{full + "%2F", 1},
		} {
			hits := e([]byte(tc.line))
			if len(hits) != tc.count {
				t.Errorf("امتداد مهرب %d وضع %t عدد %d", i, managed, len(hits))
			}
		}
	}
}

func TestEscapedIdentity(t *testing.T) {
	e := Managed([32]byte{9})
	raw := e([]byte("password=" + sample))
	mixed := e([]byte("password=%61" + sample[1:]))
	if len(raw) != 1 || len(mixed) != 1 || raw[0].Proof.ID != mixed[0].Proof.ID {
		t.Fatal("هوية الإسناد بعد الفك")
	}
	for _, suffix := range []string{"%20", "%09"} {
		hits := e([]byte("session_key=" + sample + suffix + " ; gh%70_" + sample))
		if len(hits) != 2 {
			t.Error("فقدان موضع ملاصق للفاصل")
		}
	}
}

func TestEscapedPrivacy(t *testing.T) {
	const probe = "SyntheticCanary7x29"
	for _, engine := range []scan.Analyzer{Default(), Managed([32]byte{7})} {
		line := "password=\\u0053" + probe[1:] + " ; password=" + probe
		report, err := engine.ScanSource(strings.NewReader(line), "a")
		wire, marshalErr := json.Marshal(report)
		if err != nil || marshalErr != nil || len(report.Findings) == 0 || bytes.Contains(wire, []byte(probe[1:])) {
			t.Fatal("فشل إخفاء القيمة الحرفية أو المفكوكة")
		}
	}
}
