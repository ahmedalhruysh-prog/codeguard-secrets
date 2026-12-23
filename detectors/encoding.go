package detectors

import (
	"encoding/base64"
	"encoding/hex"
	"unicode/utf8"

	"github.com/ahmedalhruysh-prog/codeguard-secrets/scan"
)

const (
	maxDepth     = 2
	maxEncoded   = 4096
	decodeBudget = 8192
)

func isHex(src []byte) bool {
	for _, c := range src {
		if !(c >= '0' && c <= '9' || c >= 'A' && c <= 'F' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// ميزانية واحدة مشتركة لجميع الفروع في السطر. لا تُرسل البيانات المفكوكة إلى السجل.
func (a *analysis) decode(src []byte, depth int) (bool, bool) {
	// لا يمكن لسلسلة بهذا الطول أن تكون Hex أو Base64 سليمة.
	if len(src) == 0 || len(src)%4 == 1 {
		return false, false
	}
	if len(src) > maxEncoded || a.attempts <= 0 || depth >= maxDepth {
		a.limits |= scan.DecodeLimit
		return false, false
	}
	var encoding *base64.Encoding
	size := len(src) / 2
	if !isHex(src) {
		encoding = base64.RawStdEncoding
		for _, c := range src {
			if c == '-' || c == '_' {
				encoding = base64.RawURLEncoding
				break
			}
		}
		if src[len(src)-1] == '=' {
			encoding = encoding.WithPadding('=')
		}
		size = encoding.DecodedLen(len(src))
	}
	if size > a.budget {
		a.limits |= scan.DecodeLimit
		return false, false
	}
	a.budget -= size
	a.attempts--
	buf := make([]byte, size)
	defer clear(buf)
	var n int
	var err error
	if encoding == nil {
		n, err = hex.Decode(buf, src)
	} else {
		n, err = encoding.Strict().Decode(buf, src)
	}
	if err != nil || !utf8.Valid(buf[:n]) {
		return false, false
	}
	for _, c := range buf[:n] {
		if c < 32 && c != '\n' && c != '\r' && c != '\t' {
			return false, false
		}
	}
	return a.inspect(buf[:n], depth+1), true
}
