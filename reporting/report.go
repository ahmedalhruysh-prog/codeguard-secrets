// تبني حزمة reporting إسقاطاً محدوداً دون مسارات أو بصمات ثابتة.
package reporting

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ahmedalhruysh-prog/codeguard-secrets/config"
	"github.com/ahmedalhruysh-prog/codeguard-secrets/detectors"
	"github.com/ahmedalhruysh-prog/codeguard-secrets/findings"
	"github.com/ahmedalhruysh-prog/codeguard-secrets/policy"
)

const Version = "0.10.0"
const MaxOutput = 32 << 20

type counts map[string]int
type Summary struct {
	Version          string              `json:"version"`
	Engine           string              `json:"engine"`
	Revision         string              `json:"revision"`
	Duration         int64               `json:"durationMs"`
	Options          config.Settings     `json:"options"`
	Effective        policy.Settings     `json:"effective"`
	Decision         policy.Decision     `json:"decision"`
	Complete         bool                `json:"complete"`
	AbsenceEvaluated bool                `json:"absenceEvaluated"`
	Stats            findings.Statistics `json:"stats"`
	Errors           counts              `json:"errors"`
	Unique           int                 `json:"unique"`
	Occurrences      int                 `json:"occurrences"`
	Raw              int                 `json:"raw"`
	New              int                 `json:"new"`
	Known            int                 `json:"known"`
	Active           int                 `json:"active"`
	Suppressed       int                 `json:"suppressed"`
	Unobserved       int                 `json:"unobserved"`
	Presence         counts              `json:"presence"`
	Severity         counts              `json:"severity"`
	Confidence       counts              `json:"confidence"`
	Rules            counts              `json:"rules"`
}
type Row struct {
	Group      int    `json:"group"`
	File       int    `json:"file"`
	Line       int    `json:"line"`
	Source     string `json:"source"`
	Status     string `json:"status"`
	Location   string `json:"location"`
	Presence   string `json:"presence"`
	Rule       string `json:"rule"`
	Severity   string `json:"severity"`
	Confidence string `json:"confidence"`
	Exception  int    `json:"exception"`
}
type document struct {
	Summary Summary `json:"summary"`
	Rows    []Row   `json:"rows"`
}

func valid(v, choices string) bool {
	for choice := range strings.FieldsSeq(choices) {
		if choice == v {
			return true
		}
	}
	return false
}
func project(r findings.Report, c config.Settings, d time.Duration) (document, error) {
	if !c.Valid() || d < 0 || len(r.Groups) > 10000 || r.Occurrences < 0 || r.Occurrences > c.MaxFindings {
		return document{}, config.Invalid
	}
	effective, _ := c.Settings.Resolve()
	s := Summary{Version: "report-1", Engine: Version, Revision: findings.Revision(), Duration: d.Milliseconds(), Options: c, Effective: effective, Complete: r.Complete, AbsenceEvaluated: r.AbsenceEvaluated, Stats: r.Stats, Errors: counts{}, Unique: r.Unique, Occurrences: r.Occurrences, Raw: r.Raw, New: r.New, Known: r.Known, Active: r.Active, Suppressed: r.Suppressed, Unobserved: len(r.Unobserved), Presence: counts{}, Severity: counts{}, Confidence: counts{}, Rules: counts{}}
	for k, n := range r.Errors {
		src, reason, ok := strings.Cut(k, ".")
		if !valid(k, "identity cancelled") && (!ok || !valid(src, "git worktree") || !valid(reason, "access unsafe files size bytes total depth entries directory findings config scan cancelled changed coverage object objects commits repository history revision options shallow missing")) {
			k = "other"
		}
		s.Errors[k] += n
	}
	ids := detectors.RuleIDs()
	rows := []Row{}
	if !c.SummaryOnly {
		rows = make([]Row, 0, r.Occurrences)
	}
	type fileID struct {
		commit string
		file   int
	}
	files := map[fileID]int{}
	total := 0
	for i, g := range r.Groups {
		if !valid(g.Presence, "unknown current historical") || !valid(g.Status, "new known observed unidentified") {
			return document{}, config.Invalid
		}
		s.Presence[g.Presence]++
		for _, l := range g.Locations {
			total++
			if total > r.Occurrences || !slices.Contains(ids, l.Rule) || !valid(l.Source, "worktree head history") || !valid(l.LocationStatus, "previous new unknown") || !valid(l.Severity, "high medium low") || !valid(l.Confidence, "high medium low") || l.Line < 1 || l.Exception < 0 || l.File < 1 || len(l.Evidence) == 0 {
				return document{}, config.Invalid
			}
			s.Rules[l.Rule]++
			s.Severity[l.Severity]++
			s.Confidence[l.Confidence]++
			if c.SummaryOnly {
				continue
			}
			key := fileID{l.Commit, l.File}
			if files[key] == 0 {
				files[key] = len(files) + 1
			}
			rows = append(rows, Row{i + 1, files[key], l.Line, l.Source, g.Status, l.LocationStatus, g.Presence, l.Rule, l.Severity, l.Confidence, l.Exception})
		}
	}
	if total != r.Occurrences {
		return document{}, config.Invalid
	}
	s.Decision = policy.Evaluate(r, c.Settings)
	return document{s, rows}, nil
}

type bounded struct {
	buf   bytes.Buffer
	limit int
}

func (b *bounded) Write(p []byte) (int, error) {
	limit := b.limit
	if limit == 0 {
		limit = MaxOutput
	}
	if len(p) > limit-b.buf.Len() {
		return 0, config.Invalid
	}
	return b.buf.Write(p)
}

// نكمل الترميز ضمن حد ثابت قبل إرسال أي بايت للمستهلك.
func Write(out io.Writer, r findings.Report, c config.Settings, d time.Duration) (int, error) {
	return WriteLimit(out, r, c, d, MaxOutput)
}

// WriteLimit لا يرسل تقريراً مبتوراً إذا تجاوزت الصيغة المختارة الميزانية.
func WriteLimit(out io.Writer, r findings.Report, c config.Settings, d time.Duration, limit int) (int, error) {
	if limit < 1 || limit > MaxOutput {
		return 3, config.Invalid
	}
	doc, e := project(r, c, d)
	if e != nil {
		return 3, e
	}
	b := &bounded{limit: limit}
	// تقدير أولي من أحجام الصفوف المقاسة لتقليل نسخ المخزن، ويبقى حد الكتابة مستقلاً.
	if len(doc.Rows) >= 128 {
		perRow := 104
		switch c.Format {
		case "sarif":
			perRow = 576
		case "html":
			perRow = 208
		case "json":
			perRow = 224
		}
		b.buf.Grow(min(limit, perRow*len(doc.Rows)+4096))
	}
	switch c.Format {
	case "json":
		e = json.NewEncoder(b).Encode(doc)
	case "sarif":
		e = sarif(b, doc)
	case "csv":
		e = table(b, doc)
	case "html", "text":
		e = human(b, doc, c.Format)
	}
	if e == nil {
		_, e = b.buf.WriteTo(out)
	}
	if e != nil {
		return 3, config.Invalid
	}
	return doc.Summary.Decision.Code, nil
}
func table(w io.Writer, d document) error {
	c := csv.NewWriter(w)
	c.UseCRLF = true
	summary, _ := json.Marshal(d.Summary)
	if e := c.Write([]string{"type", "summary", "group", "file", "line", "source", "status", "location", "presence", "rule", "severity", "confidence", "exception"}); e != nil {
		return e
	}
	if e := c.Write(append([]string{"summary", string(summary)}, make([]string, 11)...)); e != nil {
		return e
	}
	n := strconv.Itoa
	for _, x := range d.Rows {
		if e := c.Write([]string{"finding", "", n(x.Group), n(x.File), n(x.Line), x.Source, x.Status, x.Location, x.Presence, x.Rule, x.Severity, x.Confidence, n(x.Exception)}); e != nil {
			return e
		}
	}
	c.Flush()
	return c.Error()
}

type object map[string]any

type result struct {
	Rule    string `json:"ruleId"`
	Level   string `json:"level"`
	Message struct {
		Text string `json:"text"`
	} `json:"message"`
	Properties Row `json:"properties"`
	Locations  [1]struct {
		Physical struct {
			Artifact struct {
				URI string `json:"uri"`
			} `json:"artifactLocation"`
			Region struct {
				Line int `json:"startLine"`
			} `json:"region"`
		} `json:"physicalLocation"`
	} `json:"locations"`
	Suppressions []suppression `json:"suppressions,omitempty"`
}
type suppression struct {
	Kind   string `json:"kind"`
	Status string `json:"status"`
}

// نحتفظ بنتيجة واحدة أثناء الترميز ولا نبني شجرة خرائط لكل المواضع.
func sarif(w io.Writer, d document) error {
	run := object{"tool": object{"driver": object{"name": "CodeGuard Secrets", "version": Version}}, "properties": d.Summary, "invocations": []object{{"executionSuccessful": d.Summary.Complete}}}
	header, e := json.Marshal(run)
	if e != nil {
		return e
	}
	if _, e = fmt.Fprintf(w, `{"version":"2.1.0","runs":[%s,"results":[`, header[:len(header)-1]); e != nil {
		return e
	}
	enc := json.NewEncoder(w)
	var hit result
	hit.Message.Text = "بيانات اعتماد محتملة. راجع الموضع ودوّر المفتاح عند ثبوت التسريب."
	accepted := []suppression{{"external", "accepted"}}
	for i, x := range d.Rows {
		if i != 0 {
			if _, e = io.WriteString(w, ","); e != nil {
				return e
			}
		}
		hit.Rule = x.Rule
		hit.Level = map[string]string{"high": "error", "medium": "warning", "low": "note"}[x.Severity]
		hit.Properties = x
		hit.Locations[0].Physical.Artifact.URI = "file-" + strconv.Itoa(x.File)
		hit.Locations[0].Physical.Region.Line = x.Line
		hit.Suppressions = nil
		if x.Exception > 0 {
			hit.Suppressions = accepted
		}
		if e = enc.Encode(&hit); e != nil {
			return e
		}
	}
	_, e = io.WriteString(w, "]}]}\n")
	return e
}

var page = template.Must(template.New("page").Parse(`<!doctype html><html lang="ar" dir="rtl"><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; base-uri 'none'; form-action 'none'"><title>نتائج الفحص</title></head><body><h1>نتائج الفحص</h1><p>{{.Title}}</p><details><summary>التغطية والتوزيع والسياسة</summary><pre dir="auto">{{.Details}}</pre></details><table><thead><tr><th>المجموعة</th><th>الملف</th><th>السطر</th><th>المصدر</th><th>الحالة</th><th>الموضع</th><th>الوجود</th><th>القاعدة</th><th>الخطورة</th><th>الثقة</th><th>الاستثناء</th></tr></thead><tbody>{{range .Rows}}<tr><td>{{.Group}}</td><td>{{.File}}</td><td>{{.Line}}</td><td>{{.Source}}</td><td>{{.Status}}</td><td>{{.Location}}</td><td>{{.Presence}}</td><td>{{.Rule}}</td><td>{{.Severity}}</td><td>{{.Confidence}}</td><td>{{.Exception}}</td></tr>{{end}}</tbody></table></body></html>`))

func human(w io.Writer, d document, format string) error {
	s := d.Summary
	title := fmt.Sprintf("أسرار فريدة %d، مواضع %d، جديدة %d، معروفة %d، مستثناة %d، مخالفات %d. %s", s.Unique, s.Occurrences, s.New, s.Known, s.Suppressed, s.Decision.Violations, s.Decision.Reason)
	var detail strings.Builder
	o := s.Options
	fmt.Fprintf(&detail, "المحرك %s، المدة %d مللي ثانية، النمط %s، العمال %d\n", s.Engine, s.Duration, o.Mode, o.Workers)
	fmt.Fprintf(&detail, "اكتمال الفحص %t، تقييم الغياب %t، الأخطاء %v\n", s.Complete, s.AbsenceEvaluated, s.Errors)
	fmt.Fprintf(&detail, "المفحوص من الملفات %d والالتزامات %d والكائنات %d، المقروء %d بايت، المستبعد %d\n", s.Stats.Files, s.Stats.Commits, s.Stats.Objects, s.Stats.Bytes, s.Stats.Excluded)
	fmt.Fprintf(&detail, "الحدود لكل مصدر بالبايت %d وللملف %d، الملفات %d، الالتزامات %d، المواضع %d\n", o.MaxTotal, o.MaxFile, o.MaxFiles, o.MaxCommits, o.MaxFindings)
	fmt.Fprintf(&detail, "السياسة %s، الخطورة الدنيا %s، الثقة الدنيا %s، المسموح %d، رمز القرار %d\n", o.Profile, s.Effective.MinSeverity, s.Effective.MinConfidence, s.Effective.MaxNew, s.Decision.Code)
	fmt.Fprintf(&detail, "مقارنة %t، استثناءات %t، ملخص فقط %t، قواعد معطّلة %v\n", o.Compare, o.Allowlist, o.SummaryOnly, o.Disabled)
	fmt.Fprintf(&detail, "الأدلة %d، المواضع النشطة %d، الهويات غير المرصودة %d\n", s.Raw, s.Active, s.Unobserved)
	fmt.Fprintf(&detail, "الوجود %v\nالخطورة %v\nالثقة %v\nالقواعد %v\nإصدار الكشف %s", s.Presence, s.Severity, s.Confidence, s.Rules, s.Revision)
	details := detail.String()
	if format == "html" {
		return page.Execute(w, struct {
			Title, Details string
			Rows           []Row
		}{title, details, d.Rows})
	}
	if _, e := fmt.Fprintf(w, "%s\nالتغطية والتوزيع والسياسة\n%s\nالمجموعة الملف السطر المصدر الحالة الموضع الوجود القاعدة الخطورة الثقة الاستثناء\n", title, details); e != nil {
		return e
	}
	for _, x := range d.Rows {
		if _, e := fmt.Fprintln(w, x.Group, x.File, x.Line, x.Source, x.Status, x.Location, x.Presence, x.Rule, x.Severity, x.Confidence, x.Exception); e != nil {
			return e
		}
	}
	return nil
}
