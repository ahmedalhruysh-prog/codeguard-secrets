package detectors

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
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
	var key [32]byte
	rand.Read(key[:])
	return compile(key, false, nil, extra...)
}

// Managed يتلقى مفتاحاً مشتقاً مخصصاً للمقارنة فقط، ولا يصدّر القيم.
func Managed(key [32]byte) scan.Analyzer {
	return Selected(key, nil)
}

func RuleIDs() []string {
	ids := []string{"firebase-key", "high-entropy", assignmentRule().ID}
	for _, rule := range catalog() {
		ids = append(ids, rule.ID)
	}
	slices.Sort(ids)
	return slices.Compact(ids)
}

// نطبّق اختيار القواعد قبل المفاضلة كي لا تحجب قاعدة معطّلة دليلاً آخر.
func Selected(key [32]byte, disabled []string) scan.Analyzer {
	a, err := compile(key, true, slices.Clone(disabled))
	if err != nil {
		panic("خطأ في قواعد الكشف")
	}
	return a
}

func compile(key [32]byte, managed bool, disabled []string, extra ...Rule) (scan.Analyzer, error) {
	var rules []compiled
	seen := map[string]bool{"high-entropy": true}
	for _, r := range append(append(slices.Clone(extra), catalog()...), assignmentRule()) {
		if seen[r.ID] || !identifier.MatchString(r.ID) || r.Score < 1 || r.Score > 100 ||
			(r.Severity != "low" && r.Severity != "medium" && r.Severity != "high") || len(r.Pattern) > 4096 {
			return nil, errors.New("خصائص قاعدة غير صالحة أو معرّف مكرر")
		}
		// نرشّح القواعد مرة واحدة. يبقى نمط Google المشترك لتصنيف Firebase.
		if slices.Contains(disabled, r.ID) && r.ID != "google-api-key" && r.ID != assignmentRule().ID {
			continue
		}
		re, err := regexp.Compile(r.Pattern)
		if err != nil || re.MatchString("") || re.NumSubexp() > 1 {
			return nil, errors.New("نمط قاعدة غير صالح")
		}
		seen[r.ID] = true
		r.Hint = strings.ToLower(r.Hint)
		rules = append(rules, compiled{r, re})
	}
	omit := omissions{assignment: slices.Contains(disabled, assignmentRule().ID), entropy: slices.Contains(disabled, "high-entropy"), google: slices.Contains(disabled, "google-api-key"), firebase: slices.Contains(disabled, "firebase-key")}
	return func(line []byte) []scan.Match {
		if len(line) < 8 && len(extra) == 0 {
			return nil
		}
		a := analysis{omit: omit, managed: managed, key: &key, custom: len(extra), rules: rules, budget: decodeBudget, attempts: 32}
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

type slot struct {
	tag           [32]byte
	frame, offset int
}
type omissions struct{ assignment, entropy, google, firebase bool }
type analysis struct {
	omit             omissions
	managed          bool
	frames           int
	key              *[32]byte
	seen             map[slot]winner
	limits           scan.Limits
	custom           int
	rules            []compiled
	budget, attempts int
	matches          []scan.Match
}

type winner struct {
	index, rank, score int
}

// نفضّل صيغة المزوّد على سياق النقل والإسناد، ونحسم التعادل بالدرجة ثم المعرّف.
func specificity(id string, custom bool, score int) int {
	switch id {
	case "anthropic-key", "gemini-key", "sendgrid-key", "telegram-token", "vault-token":
		return 5
	case "high-entropy":
		return 0
	case "credential-assignment":
		return 1
	case "bearer-token":
		return 2
	case "database-uri", "database-dsn", "firebase-key":
		return 3
	}
	if custom {
		if score < 55 {
			return -1
		}
		return 3
	}
	return 4
}

func (a *analysis) add(id, severity string, score int, value []byte, custom bool, frame, offset int) {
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
	best := winner{len(a.matches), specificity(id, custom, score), score}
	hit := scan.Match{Rule: id, Severity: severity, Confidence: confidence}
	pos := slot{tag: tag}
	if a.managed {
		pos.frame, pos.offset = frame, offset
		proof := &scan.Proof{}
		// الترويسة وحدها لا تعرّف مادة مفتاح خاص.
		if id != "private-key" && id != "ssh-private-key" {
			proof.ID = hex.EncodeToString(tag[:])
		}
		if prior, ok := a.seen[pos]; ok {
			proof = a.matches[prior.index].Proof
		}
		proof.Evidence = append(proof.Evidence, scan.Classification{Rule: id, Severity: severity, Confidence: confidence})
		hit.Proof = proof
	}
	if prior, ok := a.seen[pos]; ok {
		if best.rank < prior.rank || best.rank == prior.rank && (score < prior.score || score == prior.score && id >= a.matches[prior.index].Rule) {
			return
		}
		best.index = prior.index
		a.matches[best.index] = hit
	} else {
		if a.seen == nil {
			a.seen = make(map[slot]winner)
		}
		a.matches = append(a.matches, hit)
	}
	a.seen[pos] = best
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

var placeholder = regexp.MustCompile(`(?i)^(?:undefined$|sk_test_|rk_test_|your[_-]|replace[_-]?me|change[_-]?me|example(?:[0-9]*|[_-](?:key|token|password|secret))$|dummy(?:$|[_-]|[0-9])|placeholder|redacted|process\.env\.|os\.getenv|os\.environ|system\.getenv|\$|\*{4}|x{8}|0{8})`)
var sessionKey = regexp.MustCompile(`(?i)(?:^|[^a-z0-9])(?:session|cookie|auth|credential|passphrase|session[_-]?(?:key|token)|جلسة)["']?\s*[:=]\s*["']?$`)
var clue = regexp.MustCompile(`(?i)password|secret|bearer|credential|api[_-]?key|auth|token|signing|private|vault|مفتاح|المرور`)
var noise = regexp.MustCompile(`(?i)checksum|sha(?:1|256|512)|digest|integrity|commit|uuid|(?:asset|resource|client|request|trace|correlation)[_-]?id|ssh-(?:rsa|ed25519)|public[_-]?key|version|etag|content[_-]?hash`)
var strongKey = regexp.MustCompile(`(?i)(?:^|[^a-z0-9])(?:vault|signing|secret|session|cookie|credential|auth|passphrase|جلسة)(?:[_-](?:key|blob|token|material|value))?["']?\s*[:=]\s*["']?$`)
var mixedCase = regexp.MustCompile(`[A-Z].*[a-z]|[a-z].*[A-Z]`)
var digit = regexp.MustCompile(`[0-9]`)
var example = regexp.MustCompile(`(?i)example|sample|fixture|mock|dummy|tutorial|مثال`)

// نطابق اسم الحقل المركب كاملاً، فلا تكفي كلمة في تعليق أو في اسم أطول.
var fixtureField = regexp.MustCompile(`(?i)^(?:(?:const|let|var|export)\s+)?["']?(?:example|sample|mock|fixture|demo|tutorial)[_-]?(?:config(?:uration)?|settings|data|payload|value)["']?\s*[:=]\s*["']?$`)
var plainIdentifier = regexp.MustCompile(`^[A-Za-z0-9]+$`)

// ينطبق الترشيح على قيمة بسيطة كاملة فقط. نحتفظ بالقيم المركبة والأعلى عشوائية.
func fixtureIdentifier(left, value, right []byte, h float64) bool {
	if h >= 5 || len(left) == 80 || !fixtureField.Match(bytes.TrimLeft(left, " \t")) || !plainIdentifier.Match(value) {
		return false
	}
	if quote := left[len(left)-1]; quote == '"' || quote == '\'' {
		if len(right) == 0 || right[0] != quote {
			return false
		}
		right = right[1:]
	}
	right = bytes.TrimLeft(right, " \t")
	return len(right) == 0 || bytes.IndexByte([]byte(",;}\n"), right[0]) >= 0
}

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

var shortPassword = regexp.MustCompile(`(?i)(?:password|passwd|pwd|passphrase|كلمة_المرور)["']?\s*(?::\s*&?(?:string|str)\s*)?(?::?[:=]|>)\s*$`)
var mixedShort = regexp.MustCompile(`(?i)[a-z][0-9]|[0-9][a-z]`)

var join = regexp.MustCompile(`"[^\S\r\n]*\+[^\S\r\n]*"|'[^\S\r\n]*\+[^\S\r\n]*'`)

// نحصر قرائن الضوضاء في الحقل الجاري كي لا يحجب معرّف مجاور سرّاً آخر.
func localLeft(left []byte) []byte {
	return left[bytes.LastIndexAny(left, ";,{}\n")+1:]
}

func (a *analysis) inspect(line []byte, depth int) bool {
	if len(line) == 0 {
		return false
	}
	if decoded := a.unescape(line, depth); decoded != nil {
		defer clear(decoded)
		if a.inspect(decoded, depth+1) {
			return true
		}
	}
	if bytes.IndexByte(line, '+') >= 0 && (bytes.IndexByte(line, '"') >= 0 || bytes.IndexByte(line, '\'') >= 0) && join.Match(line) {
		if len(line) <= maxEncoded {
			line = join.ReplaceAll(line, nil)
			defer clear(line)
		} else {
			a.limits |= scan.MatchLimit
		}
	}
	a.frames++
	frame := a.frames
	tokens := tokensOf(line)
	if len(tokens) > 64 {
		a.limits |= scan.MatchLimit
		tokens = tokens[:64]
	}
	if a.custom == 0 && len(tokens) == 0 && bytes.IndexAny(line, ":=.-Bb<") < 0 {
		return false
	}
	lower := bytes.ToLower(line)
	var covered []span
	accepted := false
	// نعطي القاعدة المتخصصة الأولوية على الإسناد العام والإنتروبيا.
	for index, rule := range a.rules[:len(a.rules)-1] {
		if rule.Hint != "" && !bytes.Contains(lower, []byte(rule.Hint)) {
			continue
		}

		for _, idx := range a.limitedMatches(rule.re, line) {
			s, e := idx[0], idx[1]
			if len(idx) == 4 {
				s, e = idx[2], idx[3]
			}
			if s < 0 || s == e {
				continue
			}
			value := line[s:e]
			if rule.ID == "openai-key" && bytes.HasPrefix(value, []byte("sk-ant-")) {
				continue
			}
			if (Contextual(rule.ID) && indirect(line, s, e)) || placeholder.Match(value) || bytes.Equal(value, []byte("AKIAIOSFODNN7EXAMPLE")) {
				continue
			}
			left := line[max(0, s-80):s]
			if rule.ID == "azure-sas" && !bytes.Contains(lower, []byte("sv=")) && !bytes.Contains(lower, []byte(".core.windows.net")) {
				continue
			}
			score := contextScore(localLeft(left), rule.Score)
			if rule.Score >= 35 {
				score = max(35, score)
			}
			if score < 35 {
				continue
			}
			if rule.ID == "google-api-key" && bytes.Contains(bytes.ToLower(localLeft(left)), []byte("firebase")) {
				if a.omit.firebase {
					continue
				}
				a.add("firebase-key", "medium", score, value, index < a.custom, frame, s)
			} else {
				if a.omit.google && rule.ID == "google-api-key" {
					continue
				}
				a.add(rule.ID, rule.Severity, score, value, index < a.custom, frame, s)
			}
			accepted = true
			if score >= 55 && index >= a.custom {
				covered = append(covered, span{s, e})
			}
		}
	}
	// نفحص الترميز قبل الإسناد حتى لا يتكرر التنبيه على الغلاف وقيمته.

	for _, idx := range tokens {
		s, e := idx.start, idx.end
		if overlaps(covered, s, e) {
			continue
		}
		found, plain := a.decode(line[s:e], depth)
		accepted = accepted || found
		if found || plain && !clue.Match(line[max(0, s-80):s]) {
			covered = append(covered, span{s, e})
		}
	}
	generic := a.rules[len(a.rules)-1]
	if !a.omit.assignment && bytes.IndexAny(line, ":=<") >= 0 {
		for _, idx := range a.limitedMatches(generic.re, line) {
			s, e := idx[2], idx[3]
			if overlaps(covered, s, e) {
				continue
			}
			if bytes.Contains(line[idx[0]:s], []byte(">")) && line[idx[0]] != '<' {
				continue
			}
			if indirect(line, s, e) || placeholder.Match(line[s:e]) || bytes.Equal(line[s:e], []byte("AKIAIOSFODNN7EXAMPLE")) {
				continue
			}
			left := localLeft(line[max(0, s-80):s])
			score := contextScore(left, generic.Score)
			if e-s < 8 {
				if !shortOK(line, left, s, e) {
					continue
				}
				score -= 15
			}
			if e-s >= 20 && Entropy(line[s:e]) >= 4 {
				score += 12
			}
			accepted = true
			if score >= 55 {
				covered = append(covered, span{s, e})
			}
			a.add(generic.ID, generic.Severity, max(35, score), line[s:e], false, frame, s)
		}
	}
	if a.omit.entropy {
		return accepted
	}
	for _, idx := range tokens {
		s, e := idx.start, idx.end
		value := line[s:e]
		if len(value) < 18 || len(value) > 256 || overlaps(covered, s, e) || placeholder.Match(value) {
			continue
		}
		left := line[max(0, s-80):s]
		left = localLeft(left)
		strong := strongKey.Match(left)
		if len(value) < 20 && !material.Match(left) {
			continue
		}
		if !strong && noise.Match(left) {
			continue
		}
		h := Entropy(value)
		if sessionID.Match(left) && h < 5 {
			continue
		}
		sensitive := strong || sessionKey.Match(left) || clue.Match(left)
		if len(value) < 24 || h < 4 {
			// نراعي سقف الإنتروبيا الممكن في العينات القصيرة مع اشتراط اسم حساس.
			floor := 3.75
			if digit.Match(value) && mixedCase.Match(value) {
				floor = min(floor, 0.78*math.Log2(float64(len(value))))
			}
			if !strong || h < floor || !(digit.Match(value) || mixedCase.Match(value)) {
				continue
			}
		}
		if !sensitive {
			if h < 4.55 || len(value) < 32 || isHex(value) {
				continue
			}
			// نتجنب تصنيف الاسم المبتور عند بلوغ حد السياق.
			if fixtureIdentifier(left, value, line[e:], h) {
				continue
			}
		}
		score := contextScore(left, 40)
		if h >= 4.5 {
			score += 8
		}
		accepted = true
		a.add("high-entropy", "medium", max(35, score), value, false, frame, s)
	}
	return accepted
}
