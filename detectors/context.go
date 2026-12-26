package detectors

import (
	"bytes"
	"regexp"
)

var reference = regexp.MustCompile(`(?i)^(?:(?:process\.env|import\.meta\.env|os\.environ|config|settings|secrets|env|var|local|data|module|this|self|system|environment)[.\[]|(?:getenv|require|ref)\b|[A-Z][A-Z0-9]*_(?:PASSWORD|SECRET|TOKEN|KEY)$)`)
var sessionID = regexp.MustCompile(`(?i)(?:^|[^a-z0-9])session[_-]?id["']?\s*[:=]\s*["']?$`)
var material = regexp.MustCompile(`(?i)(?:vault|signing|secret)[_-]material["']?\s*[:=]\s*["']?$`)
var shortLiteral = regexp.MustCompile(`[0-9!@#%&*?+-]`)

func indirect(line []byte, s, e int) bool {
	return reference.Match(line[s:e]) || e < len(line) && (line[e] == '(' || line[e] == '[')
}

func shortOK(line, left []byte, s, e int) bool {
	value := line[s:e]
	quoted := s > 0 && (line[s-1] == '"' || line[s-1] == '\'') && e < len(line) && line[e] == line[s-1]
	key := bytes.TrimRight(left, "\"'")
	password := shortPassword.Match(key)
	if !quoted {
		return password && (mixedShort.Match(value) || e-s >= 6 && mixedCase.Match(value))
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
