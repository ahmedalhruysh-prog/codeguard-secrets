package scan

import (
	"bytes"
	"regexp"
)

// لا نحتفظ إلا ببادئة محدودة خاصة بالملف الحالي، ونرفض ضم المتغيرات.
const maxContinuation = 4096

var yamlName = regexp.MustCompile(`(?i)^\s*-?\s*name:\s*["']?([a-z_][a-z0-9_]{0,79})["']?\s*$`)
var yamlValue = regexp.MustCompile(`(?i)^\s+value:\s*`)
var blockKey = regexp.MustCompile(`(?i)^\s*([\w-]*(?:password|secret|token|api_key)):\s*[|>][-+]?\s*$`)

func fragment(line []byte) byte {
	if bytes.IndexByte(line, '+') < 0 {
		return 0
	}
	line = bytes.TrimRight(line, " \t")
	if len(line) < 3 || line[len(line)-1] != '+' {
		return 0
	}
	left := bytes.TrimRight(line[:len(line)-1], " \t")
	if len(left) < 2 {
		return 0
	}
	q := left[len(left)-1]
	if (q == '"' || q == '\'') && bytes.IndexByte(left[:len(left)-1], q) >= 0 {
		return q
	}
	return 0
}

// ننسب التجميع إلى أول سطر، ونحفظ رقم سطر القيمة في إعدادات YAML.
func streamContext(next func() ([]byte, bool), process func([]byte, int) error) (Limits, error) {
	var pending, key []byte
	var first int
	var q byte
	var block bool
	var limited Limits
	for n := 1; ; n++ {
		line, ok := next()
		if !ok {
			break
		}
		if len(line) > MaxLine {
			return limited, errLong
		}
		if pending != nil {
			piece := bytes.TrimLeft(line, " \t")
			if len(piece) > 1 && piece[0] == q && bytes.IndexByte(piece[1:], q) >= 0 {
				if n-first < 4 && len(pending)+len(piece) <= maxContinuation {
					line = append(pending, piece...)
					pending = nil
					if q = fragment(line); q != 0 {
						pending = line
						continue
					}
					if e := process(line, first); e != nil {
						return limited, e
					}
					clear(line)
					continue
				}
				limited |= DecodeLimit
			}
			if e := process(pending, first); e != nil {
				return limited, e
			}
			clear(pending)
			pending = nil
		}
		if len(key) > 0 {
			tail := line
			if m := yamlValue.FindIndex(line); !block && m != nil {
				tail = line[m[1]:]
			} else if !block || len(line) == 0 || line[0] != ' ' {
				tail = nil
			}
			if len(tail) > 0 {
				if len(key)+len(tail)+1 <= maxContinuation {
					line = append(append(key, '='), bytes.TrimSpace(tail)...)
				} else {
					limited |= DecodeLimit
				}
			}
			key = nil
		}
		if len(line) <= maxContinuation && bytes.IndexByte(line, ':') >= 0 {
			if m := yamlName.FindSubmatch(line); m != nil {
				key = bytes.Clone(m[1])
				block = false
			} else if m := blockKey.FindSubmatch(line); m != nil {
				key = bytes.Clone(m[1])
				block = true
			}
		}
		if q = fragment(line); q != 0 {
			if len(line) <= maxContinuation {
				pending = bytes.Clone(line)
				first = n
				continue
			}
			limited |= DecodeLimit
		}
		if e := process(line, n); e != nil {
			return limited, e
		}
	}
	if pending != nil {
		return limited, process(pending, first)
	}
	return limited, nil
}
