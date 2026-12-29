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
	return compile(key, false, DecodeBytes, nil, extra...)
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
	return SelectedBudget(key, disabled, DecodeBytes)
}

// DecodeBytes أقصى ميزانية مشتركة لكل سطر.
const DecodeBytes = decodeBudget

func WithBudget(limit int) scan.Analyzer {
	var key [32]byte
	rand.Read(key[:])
	a, err := compile(key, false, limit, nil)
	if err != nil {
		panic("ميزانية فك غير صالحة")
	}
	return a
}

func SelectedBudget(key [32]byte, disabled []string, limit int) scan.Analyzer {
	a, err := compile(key, true, limit, slices.Clone(disabled))
	if err != nil {
		panic("خطأ في قواعد الكشف")
	}
	return a
}

func compile(key [32]byte, managed bool, limit int, disabled []string, extra ...Rule) (scan.Analyzer, error) {
	if limit < 1 || limit > DecodeBytes {
		return nil, errors.New("ميزانية فك غير صالحة")
	}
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
		if len(extra) == 0 && (len(line) < 8 || !candidate(line)) {
			return nil
		}
		a := analysis{omit: omit, managed: managed, key: &key, custom: len(extra), rules: rules, budget: limit, attempts: 32}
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
	first            slot
	firstWinner      winner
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
	case "twilio-key-sid":
		return 0
	case "high-entropy":
		return 0
	case "credential-assignment":
		return 1
	case "bearer-token":
		return 2
	case "database-uri", "database-dsn", "firebase-key":
		return 3
	}
	if Contextual(id) {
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
	a.addTag(id, severity, score, a.tag(value), custom, frame, offset)
}

func (a *analysis) tag(value []byte) [32]byte {
	mac := hmac.New(sha256.New, a.key[:])
	mac.Write(value)
	var tag [32]byte
	mac.Sum(tag[:0])
	return tag
}

func (a *analysis) addTag(id, severity string, score int, tag [32]byte, custom bool, frame, offset int) {
	if score < 35 {
		return
	}
	confidence := "low"
	if score >= 80 {
		confidence = "high"
	} else if score >= 55 {
		confidence = "medium"
	}
	best := winner{len(a.matches), specificity(id, custom, score), score}
	hit := scan.Match{Rule: id, Severity: severity, Confidence: confidence}
	pos := slot{tag: tag}
	if a.managed {
		pos.frame, pos.offset = frame, offset
	}
	// الحالة الأكثر شيوعاً موضع واحد، فلا ننشئ جدولاً إلا عند ظهور موضع آخر.
	prior, ok := a.firstWinner, len(a.matches) > 0 && a.first == pos
	if !ok && a.seen != nil {
		prior, ok = a.seen[pos]
	}
	if a.managed {
		proof := &scan.Proof{}
		// الترويسة وحدها لا تعرّف مادة مفتاح خاص.
		if id != "private-key" && id != "ssh-private-key" {
			proof.ID = hex.EncodeToString(tag[:])
		}
		if ok {
			proof = a.matches[prior.index].Proof
			for _, evidence := range proof.Evidence {
				if evidence.Rule == id && evidence.Confidence == confidence && evidence.Severity == severity {
					return
				}
			}
		}
		proof.Evidence = append(proof.Evidence, scan.Classification{Rule: id, Severity: severity, Confidence: confidence})
		hit.Proof = proof
	}
	if ok {
		if best.rank < prior.rank || best.rank == prior.rank && (score < prior.score || score == prior.score && id >= a.matches[prior.index].Rule) {
			return
		}
		best.index = prior.index
		a.matches[best.index] = hit
	} else {
		if len(a.matches) == 0 {
			a.first = pos
		}
		a.matches = append(a.matches, hit)
	}
	if pos == a.first {
		a.firstWinner = best
	} else {
		if a.seen == nil {
			a.seen = make(map[slot]winner)
		}
		a.seen[pos] = best
	}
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

var placeholder = regexp.MustCompile(`(?i)^(?:undefined$|sk_test_|rk_test_|your[_-]|replace[_-]?me|change[_-]?me|example(?:[0-9]*|[_-](?:key|token|password|secret))$|dummy(?:$|[_-]|[0-9])|placeholder|redacted|\$|\*{4}|x{8}|0{8})`)
var sessionKey = regexp.MustCompile(`(?i)(?:^|[^a-z0-9])(?:session|cookie|auth|credential|passphrase|session[_-]?(?:key|token)|جلسة)["']?\s*[:=]\s*["']?$`)
var clue = regexp.MustCompile(`(?i)password|secret|bearer|credential|api[_-]?key|auth|token|signing|private|vault|مفتاح|المرور`)
var noise = regexp.MustCompile(`(?i)checksum|sha(?:1|256|512)|digest|integrity|commit|uuid|(?:asset|resource|client|request|trace|correlation)[_-]?id|ssh-(?:rsa|ed25519)|public[_-]?key|version|etag|content[_-]?hash`)
var strongKey = regexp.MustCompile(`(?i)(?:^|[^a-z0-9])(?:vault|signing|secret|session|cookie|credential|auth|passphrase|جلسة)(?:[_-](?:key|blob|token|material|value))?["']?\s*[:=]\s*["']?$`)
var mixedCase = regexp.MustCompile(`[A-Z].*[a-z]|[a-z].*[A-Z]`)
var digit = regexp.MustCompile(`[0-9]`)
var example = regexp.MustCompile(`(?i)example|sample|fixture|mock|dummy|tutorial|مثال`)

// نطابق اسم الحقل المركب كاملاً، فلا تكفي كلمة في تعليق أو في اسم أطول.
var fixtureField = regexp.MustCompile(`(?i)^(?:(?:const|let|var|export)\s+)?["']?(?:example|sample|mock|fixture|demo|tutorial)[_-]?(?:config(?:uration)?|settings|data|payload|value)["']?\s*[:=]\s*["']?$`)

// نزن هوية البناء الصريحة فقط داخل مسار العشوائية الضعيف، بعد القواعد المتخصصة.
var buildField = regexp.MustCompile(`(?i)^(?:(?:const|let|var|export)\s+)?["']?(?:build|pipeline|workflow[_-]?run)[_-]?id["']?\s*[:=]\s*["']?$`)
var plainIdentifier = regexp.MustCompile(`^[A-Za-z0-9]+$`)

// ينطبق الترشيح على قيمة بسيطة كاملة فقط. نحتفظ بالقيم المركبة والأعلى عشوائية.
func fixtureIdentifier(left, value, right []byte, h float64) bool {
	if len(left) == 80 || !plainIdentifier.Match(value) {
		return false
	}
	field := bytes.TrimLeft(left, " \t")
	if !(h < 5 && fixtureField.Match(field)) && !(len(value) <= 64 && buildField.Match(field)) {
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
func tokensOf(line []byte, out []span) []span {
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

func (a *analysis) limitedMatches(re *regexp.Regexp, line []byte, one *[1][]int) [][]int {
	// لا نحتاج قائمة نتائج عندما تنتهي أول مطابقة عند نهاية السطر.
	first := re.FindSubmatchIndex(line)
	if first == nil {
		return nil
	}
	if first[1] == len(line) {
		one[0] = first
		return one[:]
	}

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
	a.frames++
	frame := a.frames
	if bytes.IndexAny(line, "%\\") < 0 || !escapes.Match(line) {
		return a.layer(line, depth, frame, nil, nil)
	}
	if len(line) > maxEncoded {
		a.limits |= scan.DecodeLimit
		return a.layer(line, depth, frame, nil, nil)
	}
	// نفحص الأصل أولاً، ونعيد استخدام قرار فك الرمز غير المتغيّر في الطبقات اللاحقة.
	cache := &layerCache{tokens: make(map[span]decodeResult)}
	found := a.layer(line, depth, frame, nil, cache)
	var offsets []uint16
	for {
		decoded, next := a.unescape(line, depth, offsets)
		if offsets != nil {
			clear(line)
		}
		if decoded == nil {
			for _, candidate := range cache.pending {
				if candidate.id == assignmentRule().ID && cache.classified[candidate.start] {
					continue
				}
				if cache.ends[candidate.sourceKey] > candidate.end || cache.resolved[candidate.sourceKey] == candidate.end {
					continue
				}
				a.addTag(candidate.id, candidate.severity, candidate.score, candidate.tag, false, frame, candidate.start)
			}
			return found
		}
		depth++
		line, offsets = decoded, next
		found = a.layer(line, depth, frame, offsets, cache) || found
	}
}

type layerCache struct {
	tokens      map[span]decodeResult
	specialized []span
	ends        map[sourceKey]int
	resolved    map[sourceKey]int
	classified  map[int]bool
	pending     []pendingHit
}

type sourceKey struct {
	start int
	id    string
}
type pendingHit struct {
	sourceKey
	severity   string
	score, end int
	tag        [32]byte
}

// نؤجل البادئة عند حد تهريب، ونحتفظ ببصمتها فقط. لا يحل محلها إلا
// امتداد من القاعدة نفسها عند الموضع الأصلي نفسه، أو تصنيف متخصص للغلاف.
func (a *analysis) record(cache *layerCache, id, severity string, score int, value []byte, custom bool, frame, start, end int, escaped bool) {
	if cache != nil && !custom {
		key := sourceKey{start, id}
		if cache.ends == nil {
			cache.ends = make(map[sourceKey]int)
			cache.resolved = make(map[sourceKey]int)
			cache.classified = make(map[int]bool)
		}
		cache.ends[key] = max(cache.ends[key], end)
		if id != assignmentRule().ID && score >= 55 {
			cache.classified[start] = true
		}
		if !escaped {
			cache.resolved[key] = end
		}
		if escaped {
			cache.pending = append(cache.pending, pendingHit{key, severity, score, end, a.tag(value)})
			return
		}
	}
	a.add(id, severity, score, value, custom, frame, start)
}

type decodeResult struct{ found, plain bool }

func (a *analysis) layer(line []byte, depth, frame int, offsets []uint16, cache *layerCache) bool {
	if bytes.IndexByte(line, '+') >= 0 && (bytes.IndexByte(line, '"') >= 0 || bytes.IndexByte(line, '\'') >= 0) && join.Match(line) {
		if len(line) <= maxEncoded {
			if cache != nil {
				var positions []uint16
				cursor := 0
				record := func(i int) {
					if offsets == nil {
						positions = append(positions, uint16(i))
					} else {
						positions = append(positions, offsets[i])
					}
				}
				for _, gap := range join.FindAllIndex(line, -1) {
					for ; cursor < gap[0]; cursor++ {
						record(cursor)
					}
					cursor = gap[1]
				}
				for ; cursor <= len(line); cursor++ {
					record(cursor)
				}
				offsets = positions
			}
			line = join.ReplaceAll(line, nil)
			defer clear(line)
		} else {
			a.limits |= scan.MatchLimit
		}
	}
	origin := func(i int) int {
		if offsets != nil {
			return int(offsets[i])
		}
		return i
	}
	var local [4]span
	tokens := tokensOf(line, local[:0])
	if len(tokens) > 64 {
		a.limits |= scan.MatchLimit
		tokens = tokens[:64]
	}
	if a.custom == 0 && len(tokens) == 0 && bytes.IndexAny(line, ":=.-Bb<") < 0 {
		return false
	}
	lower := bytes.ToLower(line)
	var single [1][]int
	var spans [4]span
	covered := spans[:0]
	accepted := false
	// نعطي القاعدة المتخصصة الأولوية على الإسناد العام والإنتروبيا.
	for index, rule := range a.rules[:len(a.rules)-1] {
		if rule.Hint != "" && !bytes.Contains(lower, []byte(rule.Hint)) {
			continue
		}

		for _, idx := range a.limitedMatches(rule.re, line, &single) {
			s, e := idx[0], idx[1]
			if len(idx) == 4 {
				s, e = idx[2], idx[3]
			}
			if s < 0 || s == e || e < len(line) && continuesToken(rule.ID, line[e]) {
				continue
			}
			value := line[s:e]
			if rule.ID == "basic-auth" && !validBasic(value) {
				continue
			}
			if rule.ID == "openai-key" && bytes.HasPrefix(value, []byte("sk-ant-")) {
				continue
			}
			if ((Contextual(rule.ID) || rule.ID == "http-userinfo" || rule.ID == "azure-client-secret" || rule.ID == "firebase-key") && indirect(line, s, e)) || placeholder.Match(value) || bytes.Equal(value, []byte("AKIAIOSFODNN7EXAMPLE")) {
				continue
			}
			left := line[max(0, s-80):s]
			if rule.ID == "azure-sas" && !bytes.Contains(lower, []byte("sv=")) && !bytes.Contains(lower, []byte(".core.windows.net")) {
				continue
			}
			score := contextScore(localLeft(left), rule.Score)
			if rule.ID == "bearer-token" && len(value) < 16 && idx[0] < 80 && labelField.Match(line[:idx[0]]) && plainIdentifier.Match(value) {
				score = 35
			}
			if rule.Score >= 35 {
				score = max(35, score)
			}
			if score < 35 {
				continue
			}
			escaped := cache != nil && e < len(line) && (line[e] == '%' || line[e] == '\\')
			if rule.ID == "google-api-key" && bytes.Contains(bytes.ToLower(localLeft(left)), []byte("firebase")) {
				if a.omit.firebase {
					continue
				}
				a.record(cache, "firebase-key", "medium", score, value, index < a.custom, frame, origin(s), origin(e), escaped)
			} else {
				if a.omit.google && rule.ID == "google-api-key" {
					continue
				}
				a.record(cache, rule.ID, rule.Severity, score, value, index < a.custom, frame, origin(s), origin(e), escaped)
			}
			accepted = true
			if score >= 55 && index >= a.custom {
				if cache != nil {
					cache.specialized = append(cache.specialized, span{origin(s), origin(e)})
				}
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
		key := span{origin(s), origin(e)}
		var result decodeResult
		var ok bool
		if cache != nil {
			result, ok = cache.tokens[key]
		}
		if !ok || key.end-key.start != e-s {
			result.found, result.plain = a.decode(line[s:e], depth)
			if cache != nil {
				cache.tokens[key] = result
			}
		}
		found, plain := result.found, result.plain
		accepted = accepted || found
		if found || plain && !clue.Match(line[max(0, s-80):s]) && !secretField.Match(localLeft(line[max(0, s-80):s])) {
			covered = append(covered, span{s, e})
		}
	}
	generic := a.rules[len(a.rules)-1]
	if !a.omit.assignment && bytes.IndexAny(line, ":=<") >= 0 {
		for _, idx := range a.limitedMatches(generic.re, line, &single) {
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
			session := sessionID.Match(left)
			cookie := session && sessionTransport(line[:s])
			if session && !cookie {
				continue
			}
			score := contextScore(left, generic.Score)
			if e-s < 8 {
				if !cookie && !shortOK(line, left, s, e) {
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
			a.record(cache, generic.ID, generic.Severity, max(35, score), line[s:e], false, frame, origin(s), origin(e), cache != nil && escapes.Match(line[s:e]))
		}
	}
	if a.omit.entropy {
		return accepted
	}
	for _, idx := range tokens {
		s, e := idx.start, idx.end
		value := line[s:e]
		if cache != nil && overlaps(cache.specialized, origin(s), origin(e)) {
			continue
		}
		if cache != nil && s > 0 && (line[s-1] == '%' || line[s-1] == '\\') && escapeStart.Match(line[s-1:e]) {
			continue
		}
		if len(value) < 18 || len(value) > 256 || overlaps(covered, s, e) || placeholder.Match(value) {
			continue
		}
		left := line[max(0, s-80):s]
		left = localLeft(left)
		strong := strongKey.Match(left) || secretField.Match(left)
		if len(value) < 20 && !material.Match(left) {
			continue
		}
		if !strong && noise.Match(left) {
			continue
		}
		h := Entropy(value)
		if sessionID.Match(left) && !sessionTransport(line[:s]) && h < 5 && plainIdentifier.Match(value) {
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
			// تُراجع القيم العشوائية الملتبسة ولا نحذفها بناءً على اسم المعرّف.
			mixed := h >= 4 && digit.Match(value) && mixedCase.Match(value)
			weak := mixed && (metadataField.Match(left) || h >= 4.3 && bareKey.Match(left))
			if len(value) < 32 || isHex(value) || h < 4.55 && !weak {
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
		a.add("high-entropy", "medium", max(35, score), value, false, frame, origin(s))
	}
	return accepted
}
