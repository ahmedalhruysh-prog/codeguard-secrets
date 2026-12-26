package detectors

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"regexp"
	"strconv"
	"unicode/utf16"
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
var escapes = regexp.MustCompile(`%[0-9a-fA-F]{2}|\\(?:u[0-9a-fA-F]{4}|x[0-9a-fA-F]{2}|["/\\nrtbf])`)

var escapeStart = regexp.MustCompile(`^(?:` + escapes.String() + `)`)

// تربط الخريطة كل بايت في النص المفكوك ببداية موضعه الأصلي.
// تبقى محاولات جميع الفروع ضمن ميزانية السطر حتى عند فشل التحويل.
func (a *analysis) unescape(src []byte, depth int, parent []uint16) ([]byte, []uint16) {
	if bytes.IndexAny(src, "%\\") < 0 || !escapes.Match(src) {
		return nil, nil
	}
	if depth >= maxDepth || len(src) > maxEncoded || len(src) > a.budget || a.attempts <= 0 {
		a.limits |= scan.DecodeLimit
		return nil, nil
	}
	a.attempts--
	a.budget -= len(src)
	out := make([]byte, 0, len(src))
	offsets := make([]uint16, 0, len(src)+1)
	at := func(i int) uint16 {
		if parent != nil {
			return parent[i]
		}
		return uint16(i)
	}
	for i := 0; i < len(src); {
		pos := escapes.FindIndex(src[i:])
		end := len(src)
		if pos != nil {
			end = i + pos[0]
		}
		for ; i < end; i++ {
			out = append(out, src[i])
			offsets = append(offsets, at(i))
		}
		if pos == nil {
			break
		}
		start := i
		i += pos[1] - pos[0]
		part := src[start:i]
		switch {
		case part[0] == '%' || part[1] == 'x':
			v, _ := strconv.ParseUint(string(part[len(part)-2:]), 16, 8)
			out = append(out, byte(v))
		case part[1] == 'u':
			v, _ := strconv.ParseUint(string(part[2:]), 16, 16)
			r := rune(v)
			if utf16.IsSurrogate(r) {
				if len(src)-i >= 6 && src[i] == '\\' && src[i+1] == 'u' {
					w, err := strconv.ParseUint(string(src[i+2:i+6]), 16, 16)
					if pair := utf16.DecodeRune(r, rune(w)); err == nil && pair != utf8.RuneError {
						r = pair
						i += 6
					}
				}
				if utf16.IsSurrogate(r) {
					a.limits |= scan.DecodeLimit
					// نحتفظ بالوحدة التالفة كي لا تكتسب قيم مختلفة هوية محرف بديل واحد.
					out = append(out, part...)
					for j := start; j < i; j++ {
						offsets = append(offsets, at(j))
					}
					continue
				}
			}
			out = utf8.AppendRune(out, r)
		case part[1] == 'n' || part[1] == 'r' || part[1] == 't' || part[1] == 'b' || part[1] == 'f':
			out = append(out, ' ')
		default:
			out = append(out, part[1])
		}
		for len(offsets) < len(out) {
			offsets = append(offsets, at(start))
		}
	}
	if !utf8.Valid(out) {
		a.limits |= scan.DecodeLimit
	}
	return out, append(offsets, at(len(src)))
}
