// تضم حزمة detectors قواعد الكشف المحلية.
package detectors

import (
	"bytes"
	"regexp"
)

// يكشف Assignment بيانات الاعتماد المكتوبة مباشرة في إعدادات شائعة.
type Assignment struct{}

func (Assignment) ID() string { return "credential-assignment" }

var assignment = regexp.MustCompile(`(?i)\b(?:api[_-]?key|access[_-]?token|password|secret|client[_-]?secret)["']?\s*[:=]\s*["']?[a-z0-9_./+=@!%-]{8,}`)

func (Assignment) Match(line []byte) bool {
	return (bytes.IndexByte(line, '=') >= 0 || bytes.IndexByte(line, ':') >= 0) && assignment.Match(line)
}

func (Assignment) Severity() string   { return "high" }
func (Assignment) Confidence() string { return "medium" }
