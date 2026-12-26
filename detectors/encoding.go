package detectors

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"regexp"
	"strconv"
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

// تُحسب سلسلة الهروب المتجاورة طبقة واحدة ضمن نفس ميزانية Base64 وHex.
// لا نفسّر علامة الجمع كمسافة ولا ننفذ تعليمات اللغة.
var escapes = regexp.MustCompile(`%[0-9a-fA-F]{2}|\\(?:u[0-9a-fA-F]{4}|x[0-9a-fA-F]{2}|["/\\nrt])`)

func (a *analysis) unescape(src []byte, depth int) []byte {
	if bytes.IndexAny(src, "%\\") < 0 || !escapes.Match(src) {
		return nil
	}
	if depth >= maxDepth || len(src) > maxEncoded || len(src) > a.budget || a.attempts <= 0 {
		a.limits |= scan.DecodeLimit
		return nil
	}
	a.attempts--
	a.budget -= len(src)
	out := make([]byte, 0, len(src))
	for len(src) > 0 {
		pos := escapes.FindIndex(src)
		if pos == nil {
			out = append(out, src...)
			break
		}
		out = append(out, src[:pos[0]]...)
		part := src[pos[0]:pos[1]]
		src = src[pos[1]:]
		switch {
		case part[0] == '%' || part[1] == 'x':
			v, _ := strconv.ParseUint(string(part[len(part)-2:]), 16, 8)
			out = append(out, byte(v))
		case part[1] == 'u':
			v, _ := strconv.ParseUint(string(part[2:]), 16, 16)
			if !utf8.ValidRune(rune(v)) {
				clear(out)
				return nil
			}
			out = utf8.AppendRune(out, rune(v))
		case part[1] == 'n' || part[1] == 'r' || part[1] == 't':
			out = append(out, ' ')
		default:
			out = append(out, part[1])
		}
	}
	if !utf8.Valid(out) {
		clear(out)
		return nil
	}
	return out
}
