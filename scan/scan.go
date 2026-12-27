// تمرّر حزمة scan المدخلات غير الموثوقة تدريجياً إلى كواشف موثوقة لا تحتفظ بالحالة.
package scan

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"regexp"
	"strconv"
	"strings"
)

// يجب ألا يحتفظ Detector بالسطر المستعار أو يعدّله.
type Detector interface {
	ID() string
	Severity() string
	Confidence() string
	Match(line []byte) bool
}

// بيانات الإدارة اختيارية ولا تدخل عقود التقارير السابقة.
type Classification struct {
	Rule       string `json:"rule"`
	Severity   string `json:"severity"`
	Confidence string `json:"confidence"`
}
type Proof struct {
	ID       string
	Evidence []Classification
}
type Finding struct {
	Proof       *Proof  `json:"-"`
	Path        *string `json:"path"`
	Severity    string  `json:"severity"`
	Confidence  string  `json:"confidence"`
	Fingerprint string  `json:"fingerprint"`
	Rule        string  `json:"rule"`
	Line        int     `json:"line"`
}

// تُنقل حدود التغطية إلى المستدعي خارج مخطط JSON القديم.
type Limits uint8

const (
	MatchLimit Limits = 1 << iota
	DecodeLimit
)

func (l Limits) Error() string { return "تغطية الكشف محدودة" }

type Report struct {
	Limits   Limits    `json:"-"`
	Version  string    `json:"version"`
	Findings []Finding `json:"findings"`
}

type Engine interface {
	ScanSource(io.Reader, string) (Report, error)
}

// يطبّق Lines القواعد بترتيب تسجيلها. يجب أن تكون المعرّفات ثوابت محددة مسبقاً.
type Lines []Detector

const MaxLine = 1024 * 1024
const MaxFindings = 10000

func (rules Lines) Scan(r io.Reader) (Report, error) {
	return rules.ScanSource(r, "")
}

var ruleID = regexp.MustCompile(`^[a-z][a-z0-9-]{0,63}$`)
var level = regexp.MustCompile(`^(low|medium|high)$`)
var relative = regexp.MustCompile(`^([a-zA-Z0-9_.-]+/)*[a-zA-Z0-9_.-]+$`)

func SafePath(path string) bool {
	return len(path) <= 512 && fs.ValidPath(path) && path != "." && relative.MatchString(path)
}

// صلاحية المسار للقراءة لا تعني صلاحية نشره. لا نحاول تخمين شكل السر.
func publicPath(path string) bool {
	for part := range strings.SplitSeq(path, "/") {
		switch part {
		case "src", "cmd", "internal", "pkg", "app", "lib", "config", "test", "tests",
			"main.go", "config.go", "config.json", "config.yaml", "config.yml", "config.env",
			"app.go", "app.py", "main.py", "index.js", "README.md", "go.mod", "Dockerfile":
		default:
			return false
		}
	}
	return true
}

// البصمة تصف الموضع فقط. لا تستقبل محتوى السطر أو قيمة السر.
func fingerprint(path, rule string, line int) string {
	var buf [160]byte
	data := append(buf[:0], "codeguard-location-v1\x00"...)
	data = append(data, path...)
	data = append(data, 0)
	data = append(data, rule...)
	data = strconv.AppendInt(append(data, 0), int64(line), 10)
	sum := sha256.Sum256(data)
	var dst [64]byte
	hex.Encode(dst[:], sum[:])
	return string(dst[:])
}

// يستقبل المحلل سطراً مستعاراً ويعيد بيانات وصفية فقط.
// إذا كان Limits غير صفري فهذا إشعار للمحرك ولا يمثل نتيجة.
type Match struct {
	Proof                      *Proof `json:"-"`
	Rule, Severity, Confidence string
	Limits                     Limits
}
type Analyzer func([]byte) []Match

func (rules Lines) ScanSource(r io.Reader, path string) (Report, error) {
	return collect(r, path, rules.ScanTo)
}
func (a Analyzer) ScanSource(r io.Reader, path string) (Report, error) {
	return collect(r, path, a.ScanTo)
}

func collect(r io.Reader, path string, stream func(io.Reader, string, func(Finding) bool) error) (Report, error) {
	result, err := CollectLimit(r, path, stream, MaxFindings)
	if err != nil {
		return Report{}, err
	}
	return result, nil
}

// CollectLimit يوقف مولد النتائج بمجرد إثبات تجاوز العدد المطلوب.
func CollectLimit(r io.Reader, path string, stream func(io.Reader, string, func(Finding) bool) error, limit int) (Report, error) {
	if limit < 1 || limit > MaxFindings {
		return Report{}, ErrLimit
	}
	result := Report{Version: "2", Findings: []Finding{}}
	err := stream(r, path, func(f Finding) bool {
		if len(result.Findings) >= limit {
			return false
		}
		result.Findings = append(result.Findings, f)
		return true
	})
	if errors.As(err, &result.Limits) {
		return result, nil
	}
	return result, err
}

var errLong = errors.New("تجاوز طول السطر الحد المسموح")
var ErrLimit = errors.New("تجاوز عدد النتائج الحد المسموح")

// يمرر النتائج مؤقتاً إلى المستدعي، الذي يتحقق من نجاح الملف قبل اعتمادها.
func (rules Lines) ScanTo(r io.Reader, path string, emit func(Finding) bool) error {
	return streamLines(r, path, emit, rules, nil)
}

func (a Analyzer) ScanTo(r io.Reader, path string, emit func(Finding) bool) error {
	return streamLines(r, path, emit, nil, a)
}

func streamLines(r io.Reader, path string, emit func(Finding) bool, rules Lines, analyze Analyzer) error {
	var limited Limits
	var source *string
	if path != "" {
		if !SafePath(path) {
			return errors.New("مسار غير صالح")
		}
		if publicPath(path) {
			source = &path
		} else {
			// لا نترك أثراً للاسم المحجوب في بصمة قابلة للمقارنة.
			path = ""
		}
	}
	for _, rule := range rules {
		if !ruleID.MatchString(rule.ID()) || !level.MatchString(rule.Severity()) || !level.MatchString(rule.Confidence()) {
			return errors.New("خصائص القاعدة غير صالحة")
		}
	}

	s := bufio.NewScanner(r)
	// لا نعامل آخر سطر مبتور بسبب خطأ قراءة كنص كامل.
	s.Split(func(data []byte, atEOF bool) (int, []byte, error) {
		return bufio.ScanLines(data, atEOF && s.Err() == nil)
	})
	// نبدأ بمخزن صغير للملفات القصيرة دون الاعتماد على الحجم لضبط حد السطر.
	initial := 32 * 1024
	if sized, ok := r.(interface{ RemainingBytes() int64 }); ok {
		// الملفات الصغيرة والمتوسطة تتطلب حجزاً أقل مع استمرار نمو المخزن للأسطر الطويلة.
		if sized.RemainingBytes() <= 128<<10 {
			initial = 8 << 10
		}
		initial = int(min(int64(initial), max(int64(256), sized.RemainingBytes())))
	}
	if sized, ok := r.(interface{ Len() int }); ok {
		initial = max(256, min(initial-1, sized.Len())+1)
	}
	s.Buffer(make([]byte, initial), MaxLine+2)
	process := func(line []byte, n int) error {
		if analyze != nil {
			var ordinals map[string]int
			matches := analyze(line)
			if len(matches) > 1 {
				ordinals = make(map[string]int)
			}
			for _, m := range matches {
				if m.Limits != 0 {
					limited |= m.Limits
					continue
				}
				if !ruleID.MatchString(m.Rule) || !level.MatchString(m.Severity) || !level.MatchString(m.Confidence) {
					return errors.New("نتيجة غير صالحة")
				}
				location := m.Rule
				if ordinals != nil {
					ordinals[m.Rule]++
					if n := ordinals[m.Rule]; n > 1 {
						location = fmt.Sprintf("%s#%d", m.Rule, n)
					}
				}
				if !emit(Finding{Proof: m.Proof, Rule: m.Rule, Line: n, Path: source, Severity: m.Severity, Confidence: m.Confidence, Fingerprint: fingerprint(path, location, n)}) {
					return ErrLimit
				}
			}
		}
		for _, rule := range rules {
			if rule.Match(line) {
				if !emit(Finding{Rule: rule.ID(), Line: n, Path: source, Severity: rule.Severity(), Confidence: rule.Confidence(), Fingerprint: fingerprint(path, rule.ID(), n)}) {
					return ErrLimit
				}
			}
		}
		return nil
	}
	if analyze != nil {
		extra, e := streamContext(func() ([]byte, bool) {
			if !s.Scan() {
				return nil, false
			}
			return s.Bytes(), true
		}, process)
		if e != nil {
			return e
		}
		limited |= extra
	} else {
		for n := 1; s.Scan(); n++ {
			if len(s.Bytes()) > MaxLine {
				return errLong
			}
			if e := process(s.Bytes(), n); e != nil {
				return e
			}
		}
	}
	if s.Err() != nil {
		return errors.New("تعذّر فحص المدخلات")
	}
	if limited != 0 {
		return limited
	}
	return nil
}
