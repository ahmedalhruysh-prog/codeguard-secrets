package detectors

import (
	"bytes"
	"encoding/base64"
	"regexp"
)

// البادئة وحدها لا تثبت الصلاحية. معرّف مفتاح تويليو مؤشر مراجعة منخفض الخطورة.
func structuredRules() []Rule {
	return []Rule{
		{"http-userinfo", "high", "://", `(?i)\bhttps?://[^\s/:@?#]*:([^\s/@?"'#]+)@(?:\[[0-9a-f:]+\]|[a-z0-9])`, 92},
		{"shopify-token", "high", "shp", `\bshp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}`, 94},
		{"mailgun-legacy", "high", "key-", `\bkey-[a-fA-F0-9]{32}`, 78},
		{"twilio-key-sid", "low", "sk", `\bSK[a-fA-F0-9]{32}`, 40},
		{"square-secret", "high", "sq0csp-", `\bsq0csp-[a-zA-Z0-9_-]{43}`, 95},
		{"basic-auth", "high", "basic", `(?i)\bbasic[ \t]+([a-z0-9+/]{4,512}={0,2})`, 90},
		{"linear-key", "high", "lin_api_", `\blin_api_[a-zA-Z0-9]{40}`, 90},
	}
}

var metadataField = regexp.MustCompile(`(?i)^\s*["']?(?:(?:job|object)[_-]?id|public[_-]?nonce)["']?\s*[:=]\s*["']?$`)
var labelField = regexp.MustCompile(`(?i)^\s*(?:public|display)\s+(?:label|caption)\s+$`)

// نتحقق محلياً من بنية اسم المستخدم وكلمة المرور دون الاحتفاظ بالنص المفكوك.
func validBasic(v []byte) bool {
	if len(v) > 512 {
		return false
	}
	var buf [384]byte
	defer clear(buf[:])
	enc := base64.StdEncoding.Strict()
	if len(v)%4 != 0 {
		enc = base64.RawStdEncoding.Strict()
	}
	n, err := enc.Decode(buf[:], v)
	if err != nil {
		return false
	}
	i := bytes.IndexByte(buf[:n], ':')
	if i < 0 || i+1 == n {
		return false
	}
	for _, c := range buf[:n] {
		if c < 32 || c == 127 {
			return false
		}
	}
	return true
}

// الإسناد إلى مفتاح مبهم أضعف من اسم مزود محدد.
var bareKey = regexp.MustCompile(`(?i)^\s*["']?key["']?\s*[:=]\s*["']?$`)
var secretField = regexp.MustCompile(`(?i)(?:^|[^a-z0-9])se{1,2}cret[_-](?:value|key)["']?\s*[:=]\s*["']?$`)
