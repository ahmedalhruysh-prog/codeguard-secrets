package detectors

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"math"
	"regexp"
	"slices"
	"strings"

	"github.com/ahmedalhruysh-prog/codeguard-secrets/scan"
)

// Hint نص لاتيني إلزامي داخل المطابقة لتسريع الرفض الأولي، ويمكن تركه فارغاً.
type Rule struct {
	ID, Severity, Hint, Pattern string
	Score                       int
}

type compiled struct {
	Rule
	re *regexp.Regexp
}

var identifier = regexp.MustCompile(`^[a-z][a-z0-9-]{0,63}$`)

// يبني سجلاً ثابتاً مرة واحدة. تضاف القواعد المتخصصة قبل القواعد العامة.
func New(extra ...Rule) (scan.Analyzer, error) {
	var rules []compiled
	seen := map[string]bool{"high-entropy": true}
	for _, r := range append(append(slices.Clone(extra), builtins()...), assignmentRule()) {
		if seen[r.ID] || !identifier.MatchString(r.ID) || r.Score < 1 || r.Score > 100 ||
			(r.Severity != "low" && r.Severity != "medium" && r.Severity != "high") || len(r.Pattern) > 4096 {
			return nil, errors.New("خصائص قاعدة غير صالحة أو معرّف مكرر")
		}
		re, err := regexp.Compile(r.Pattern)
		if err != nil || re.MatchString("") || re.NumSubexp() > 1 {
			return nil, errors.New("نمط قاعدة غير صالح")
		}
		seen[r.ID] = true
		r.Hint = strings.ToLower(r.Hint)
		rules = append(rules, compiled{r, re})
	}
	// مفتاح محلي مؤقت للمقارنة فقط، لا يدخل في بصمة التقرير.
	var key [32]byte
	rand.Read(key[:])
	return func(line []byte) []scan.Match {
		if len(line) < 8 && len(extra) == 0 {
			return nil
		}
		a := analysis{key: &key, custom: len(extra) > 0, rules: rules, budget: decodeBudget, attempts: 32}
		a.inspect(line, 0)
		if a.limits != 0 {
			a.matches = append(a.matches, scan.Match{Limits: a.limits})
		}
		return a.matches
	}, nil
}

func Default() scan.Analyzer {
	engine, err := New()
	if err != nil {
		panic("تعذّر تحميل القواعد المدمجة")
	}
	return engine
}

// نحسب الإنتروبيا بالبت لكل بايت. لا نحتفظ بالمدخل في أي حالة مشتركة.
func Entropy(data []byte) float64 {
	var counts [256]int
	for _, v := range data {
		counts[v]++
	}
	var h float64
	for _, count := range counts {
		if count != 0 {
			p := float64(count) / float64(len(data))
			h -= p * math.Log2(p)
		}
	}
	return h
}

type analysis struct {
	key              *[32]byte
	seen             map[[32]byte]int
	limits           scan.Limits
	custom           bool
	rules            []compiled
	budget, attempts int
	matches          []scan.Match
}

func (a *analysis) add(id, severity string, score int, value []byte) {
	if score < 35 {
		return
	}
	confidence := "low"
	if score >= 80 {
		confidence = "high"
	} else if score >= 55 {
		confidence = "medium"
	}
	mac := hmac.New(sha256.New, a.key[:])
	mac.Write(value)
	var tag [32]byte
	mac.Sum(tag[:0])
	if i, ok := a.seen[tag]; ok {
		if confidence == "high" || a.matches[i].Confidence == "low" {
			a.matches[i].Confidence = confidence
		}
		return
	}
	if a.seen == nil {
		a.seen = make(map[[32]byte]int)
	}
	a.seen[tag] = len(a.matches)
	a.matches = append(a.matches, scan.Match{Rule: id, Severity: severity, Confidence: confidence})
}

type span struct{ start, end int }

func overlaps(spans []span, s, e int) bool {
	for _, v := range spans {
		if s < v.end && e > v.start {
			return true
		}
	}
	return false
}

var placeholder = regexp.MustCompile(`(?i)^(?:undefined$|sk_test_|rk_test_|your[_-]|replace[_-]?me|change[_-]?me|example(?:$|[_-]|[0-9])|dummy(?:$|[_-]|[0-9])|placeholder|redacted|process\.env\.|os\.getenv|os\.environ|system\.getenv|\$|\*{4}|x{8}|0{8})`)
var sessionKey = regexp.MustCompile(`(?i)(?:^|[^a-z0-9])(?:session|cookie|auth|credential|passphrase|session[_-]?(?:key|token)|جلسة)["']?\s*[:=]\s*["']?$`)
var clue = regexp.MustCompile(`(?i)password|secret|bearer|credential|api[_-]?key|auth|token|signing|private|vault|مفتاح|المرور`)
var noise = regexp.MustCompile(`(?i)checksum|sha(?:1|256|512)|digest|integrity|commit|uuid|(?:client|request|trace|correlation)[_-]?id|ssh-(?:rsa|ed25519)|public[_-]?key|version|etag|content[_-]?hash`)
var example = regexp.MustCompile(`(?i)example|sample|fixture|mock|dummy|tutorial|مثال`)

// نحصر جهد تحليل الرموز في أول 64 مرشحاً لكل طبقة.
func tokensOf(line []byte) []span {
	var out []span
	start := 0
	for i := 0; i <= len(line); i++ {
		if i < len(line) {
			c := line[i]
			if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '+' || c == '/' || c == '~' || c == '-' {
				continue
			}
		}
		if i-start >= 16 {
			end := i
			for end < len(line) && end < i+2 && line[end] == '=' {
				end++
			}
			out = append(out, span{start, end})
			if len(out) == 65 {
				break
			}
		}
		start = i + 1
	}
	return out
}

func contextScore(left []byte, score int) int {
	if clue.Match(left) {
		score += 10
	}
	if example.Match(left) {
		score -= 25
	}
	if noise.Match(left) {
		score -= 35
	}
	return min(score, 100)
}

func (a *analysis) limitedMatches(re *regexp.Regexp, line []byte) [][]int {
	hits := re.FindAllSubmatchIndex(line, 65)
	if len(hits) > 64 {
		a.limits |= scan.MatchLimit
		return hits[:64]
	}
	return hits
}

var shortPassword = regexp.MustCompile(`(?i)(?:password|passwd|pwd|passphrase|كلمة_المرور)["']?\s*:?[:=]\s*$`)
var mixedShort = regexp.MustCompile(`(?i)[a-z][0-9]|[0-9][a-z]`)

var join = regexp.MustCompile(`"[^\S\r\n]*\+[^\S\r\n]*"|'[^\S\r\n]*\+[^\S\r\n]*'`)

func (a *analysis) inspect(line []byte, depth int) bool {
	if len(line) == 0 {
		return false
	}
	if bytes.IndexByte(line, '+') >= 0 && (bytes.IndexByte(line, '"') >= 0 || bytes.IndexByte(line, '\'') >= 0) && join.Match(line) {
		if len(line) <= maxEncoded {
			line = join.ReplaceAll(line, nil)
			defer clear(line)
		} else {
			a.limits |= scan.MatchLimit
		}
	}
	tokens := tokensOf(line)
	if len(tokens) > 64 {
		a.limits |= scan.MatchLimit
		tokens = tokens[:64]
	}
	if !a.custom && len(tokens) == 0 && bytes.IndexAny(line, ":=.-Bb") < 0 {
		return false
	}
	lower := bytes.ToLower(line)
	var covered []span
	// نعطي القاعدة المتخصصة الأولوية على الإسناد العام والإنتروبيا.
	for _, rule := range a.rules[:len(a.rules)-1] {
		if rule.Hint != "" && !bytes.Contains(lower, []byte(rule.Hint)) {
			continue
		}

		for _, idx := range a.limitedMatches(rule.re, line) {
			s, e := idx[0], idx[1]
			if len(idx) == 4 {
				s, e = idx[2], idx[3]
			}
			if s < 0 || s == e || overlaps(covered, s, e) {
				continue
			}
			value := line[s:e]
			if placeholder.Match(value) || bytes.Equal(value, []byte("AKIAIOSFODNN7EXAMPLE")) {
				continue
			}
			left := line[max(0, s-80):s]
			if rule.ID == "azure-sas" && !bytes.Contains(lower, []byte("sv=")) && !bytes.Contains(lower, []byte(".core.windows.net")) {
				continue
			}
			score := contextScore(left, rule.Score)
			if rule.ID == "google-api-key" && bytes.Contains(bytes.ToLower(left), []byte("firebase")) {
				a.add("firebase-key", "medium", score, value)
			} else {
				a.add(rule.ID, rule.Severity, score, value)
			}
			covered = append(covered, span{s, e})
		}
	}
	// نفحص الترميز قبل الإسناد حتى لا يتكرر التنبيه على الغلاف وقيمته.

	for _, idx := range tokens {
		s, e := idx.start, idx.end
		if overlaps(covered, s, e) {
			continue
		}
		found, plain := a.decode(line[s:e], depth)
		if found || plain && !clue.Match(line[max(0, s-80):s]) {
			covered = append(covered, span{s, e})
		}
	}
	generic := a.rules[len(a.rules)-1]
	if bytes.IndexAny(line, ":=") >= 0 {
		for _, idx := range a.limitedMatches(generic.re, line) {
			s, e := idx[2], idx[3]
			if overlaps(covered, s, e) {
				continue
			}
			covered = append(covered, span{s, e})
			if e < len(line) && line[e] == '(' || placeholder.Match(line[s:e]) || bytes.Equal(line[s:e], []byte("AKIAIOSFODNN7EXAMPLE")) {
				continue
			}
			score := contextScore(line[max(0, s-80):s], generic.Score)
			if e-s < 8 {
				quoted := s > 0 && (line[s-1] == '\'' || line[s-1] == '"') && e < len(line) && line[e] == line[s-1]
				if !quoted && !(shortPassword.Match(line[max(0, s-80):s]) && mixedShort.Match(line[s:e])) {
					continue
				}
				score -= 15
			}
			if e-s >= 20 && Entropy(line[s:e]) >= 4 {
				score += 12
			}
			a.add(generic.ID, generic.Severity, score, line[s:e])
		}
	}
	for _, idx := range tokens {
		s, e := idx.start, idx.end
		value := line[s:e]
		if len(value) < 24 || len(value) > 256 || overlaps(covered, s, e) || placeholder.Match(value) {
			continue
		}
		left := line[max(0, s-80):s]
		if noise.Match(left) || example.Match(left) {
			continue
		}
		h := Entropy(value)
		if h < 4.0 || (!sessionKey.Match(left) && !clue.Match(left) && (h < 4.55 || len(value) < 32 || isHex(value))) {
			continue
		}
		score := contextScore(left, 40)
		if h >= 4.5 {
			score += 8
		}
		a.add("high-entropy", "medium", score, value)
		covered = append(covered, span{s, e})
	}
	return len(covered) > 0
}
