package detectors

import (
	"bytes"
	"regexp"
)

var reference = regexp.MustCompile(`(?i)^(?:(?:process\.env|import\.meta\.env|os\.environ|config|settings|secrets|env|var|local|data|module|this|self|system|environment)[.\[]|(?:getenv|require|ref|os\.getenv|system\.getenv)\b|[A-Z][A-Z0-9]*_(?:PASSWORD|SECRET|TOKEN|KEY)$)`)
var sessionID = regexp.MustCompile(`(?i)(?:^|[^a-z0-9])session[_-]?id["']?\s*[:=]\s*["']?$`)
var material = regexp.MustCompile(`(?i)(?:vault|signing|secret)[_-]material["']?\s*[:=]\s*["']?$`)
var shortLiteral = regexp.MustCompile(`[0-9!@#%&*?+-]`)

func quotedValue(line []byte, s, e int) bool {
	return s > 0 && e < len(line) && (line[s-1] == '"' || line[s-1] == '\'') && line[e] == line[s-1]
}

func indirect(line []byte, s, e int) bool {
	if quotedValue(line, s, e) {
		return false
	}
	return reference.Match(line[s:e]) || e < len(line) && (line[e] == '(' || line[e] == '[')
}

func shortOK(line, left []byte, s, e int) bool {
	value := line[s:e]
	quoted := quotedValue(line, s, e)
	key := bytes.TrimRight(left, "\"'")
	password := shortPassword.Match(key)
	if !quoted {
		if !password || shortReference.Match(value) {
			return false
		}
		// لا نقبل كلمة قصيرة بسيطة في تعبير برمجي بلا قرينة إسناد مستقلة.
		if mixedShort.Match(value) || len(value) >= 5 && mixedCase.Match(value) {
			return true
		}
		if e != len(line) || !standalonePassword.Match(line[:s]) || !plainIdentifier.Match(value) {
			return false
		}
		if len(value) == 5 {
			return variedLiteral(value)
		}
		return len(value) >= 6 && Entropy(value) >= 2.5
	}
	if len(value) >= 6 {
		return true
	}
	if !password {
		return false
	}
	if shortLiteral.Match(value) || mixedCase.Match(value) {
		return true
	}
	// لا نعد تسلسلاً أبجدياً بسيطاً قصيراً دليلاً كافياً.
	if len(value) == 4 {
		return !shortReference.Match(value) && variedLiteral(value)
	}
	if len(value) < 5 || Entropy(value) < 1.8 {
		return false
	}
	for i := 1; i < len(value); i++ {
		if value[i] != value[i-1]+1 {
			return true
		}
	}
	return false
}

// نعامل ملف تعريف الارتباط كقرينة نقل للمصادقة حتى عندما تكون القيمة ضعيفة.
var cookieHeader = regexp.MustCompile(`(?i)(?:^|[[:space:]"'])(?:set-)?cookie\s*:\s*`)
var shortReference = regexp.MustCompile(`(?i)^(?:object|number|string|false|true|null|nil|none|value|secret|passwd|return|random|config|public|private|default|example|sample|unknown|missing|enabled|boolean|undefined)$`)

// نميّز ملف إعداد بسيطاً عن تعبير يستعمل اسماً محلياً.
var standalonePassword = regexp.MustCompile(`(?i)^\s*(?:password|passwd|pwd|passphrase|كلمة_المرور)\s*=\s*$`)

func sessionTransport(left []byte) bool {
	return cookieHeader.Match(left[max(0, len(left)-512):])
}

// قرينة إضافية للنصوص القصيرة شديدة الالتباس، لا تُستخدم وحدها خارج حقل كلمة مرور.
func variedLiteral(v []byte) bool {
	ascending, descending := true, true
	repeats := 0
	for i := 1; i < len(v); i++ {
		if bytes.IndexByte(v[:i], v[i]) >= 0 {
			repeats++
			if repeats > 1 {
				return false
			}
		}
		ascending = ascending && v[i] == v[i-1]+1
		descending = descending && v[i]+1 == v[i-1]
	}
	return !ascending && !descending
}
