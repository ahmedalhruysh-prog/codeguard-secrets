package discovery

import (
	"path"
	"strings"
)

type rule struct {
	base, pattern         string
	negate, dir, anchored bool
}

// النجمتان كمكوّن مستقل تطابقان صفراً أو أكثر من المجلدات دون استدعاء ذاتي.
func glob(pattern, name string) bool {
	parts := strings.Split(pattern, "/")
	names := strings.Split(name, "/")
	i, j, star, retry := 0, 0, -1, 0
	for j < len(names) {
		if i < len(parts) && parts[i] == "**" {
			star = i
			i++
			retry = j
			continue
		}
		if i < len(parts) {
			if ok, _ := path.Match(parts[i], names[j]); ok {
				i++
				j++
				continue
			}
		}
		if star < 0 {
			return false
		}
		retry++
		j = retry
		i = star + 1
	}
	for i < len(parts) && parts[i] == "**" {
		i++
	}
	return i == len(parts)
}

func parseRule(base, s string) (rule, bool) {
	r := rule{base: base}
	r.negate = strings.HasPrefix(s, "!")
	s = strings.TrimPrefix(s, "!")
	r.dir = strings.HasSuffix(s, "/")
	s = strings.TrimSuffix(s, "/")
	r.anchored = strings.Contains(s, "/")
	r.pattern = strings.TrimPrefix(s, "/")
	_, err := path.Match(r.pattern, "")
	return r, err == nil && r.pattern != "" && len(s) <= 256
}

func (r rule) matches(name string, isDir bool) bool {
	if r.dir && !isDir {
		return false
	}
	if r.base != "" {
		name = strings.TrimPrefix(name, r.base+"/")
	}
	if !r.anchored {
		name = path.Base(name)
		if r.pattern != "**" {
			matched, _ := path.Match(r.pattern, name)
			return matched
		}
	}
	return glob(r.pattern, name)
}

func ignored(rules []rule, name string, isDir bool) bool {
	skip := false
	for _, r := range rules {
		if r.matches(name, isDir) {
			skip = !r.negate
		}
	}
	return skip
}
