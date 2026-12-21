// Package detectors implements local detection rules.
package detectors

import (
	"bytes"
	"regexp"
)

// Assignment detects literal credentials in common configuration formats.
type Assignment struct{}

func (Assignment) ID() string { return "credential-assignment" }

var assignment = regexp.MustCompile(`(?i)\b(?:api[_-]?key|access[_-]?token|password|secret|client[_-]?secret)["']?\s*[:=]\s*["']?[a-z0-9_./+=@!%-]{8,}`)

func (Assignment) Match(line []byte) bool {
	return (bytes.IndexByte(line, '=') >= 0 || bytes.IndexByte(line, ':') >= 0) && assignment.Match(line)
}
