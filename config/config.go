// تقرأ حزمة config وثيقة مسطحة من مخزن اختاره المستخدم صراحة.
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"unicode/utf8"

	"github.com/ahmedalhruysh-prog/codeguard-secrets/detectors"
	"github.com/ahmedalhruysh-prog/codeguard-secrets/findings"
	"github.com/ahmedalhruysh-prog/codeguard-secrets/policy"
)

var Invalid = errors.New("إعدادات غير صالحة")

type Settings struct {
	Version     string `json:"version"`
	Mode        string `json:"mode"`
	Workers     int    `json:"workers"`
	MaxFindings int    `json:"maxFindings"`
	findings.Limits
	policy.Settings
	Format      string `json:"format"`
	SummaryOnly bool   `json:"summaryOnly"`
	Compare     bool   `json:"compare"`
	Allowlist   bool   `json:"allowlist"`
}

func Defaults() Settings {
	return Settings{Version: "config-1", Mode: "worktree", Workers: 4, MaxFindings: 10000, Limits: findings.Limits{MaxFiles: 10000, MaxCommits: 1000, MaxFile: 10000000, MaxTotal: 500000000, Disabled: []string{}}, Settings: policy.Settings{Profile: "strict"}, Format: "json"}
}

func (c Settings) Valid() bool {
	_, ok := c.Settings.Resolve()
	ids := detectors.RuleIDs()
	if !ok || c.Version != "config-1" || !slices.Contains([]string{"worktree", "git", "both"}, c.Mode) || !slices.Contains([]string{"json", "csv", "sarif", "html", "text"}, c.Format) || c.Workers < 1 || c.Workers > 8 || c.MaxFindings < 1 || c.MaxFindings > 10000 || c.MaxFiles < 1 || c.MaxFiles > 100000 || c.MaxCommits < 1 || c.MaxCommits > 100000 || c.MaxFile < 1 || c.MaxFile > 64<<20 || c.MaxTotal < 1 || c.MaxTotal > 10<<30 || c.Disabled == nil || len(c.Disabled) >= len(ids) {
		return false
	}
	for i, id := range c.Disabled {
		if !slices.Contains(ids, id) || slices.Contains(c.Disabled[:i], id) {
			return false
		}
	}
	return true
}

// لا يسمح العقد بأي كائن متداخل. المصفوفة الوحيدة قائمة أسماء قواعد.
func Parse(data []byte) (Settings, error) {
	c := Defaults()
	if len(data) > 64<<10 || !utf8.Valid(data) {
		return Settings{}, Invalid
	}
	encoded, _ := json.Marshal(c)
	var allowed map[string]json.RawMessage
	if json.Unmarshal(encoded, &allowed) != nil {
		return Settings{}, Invalid
	}
	d := json.NewDecoder(bytes.NewReader(data))
	if t, e := d.Token(); e != nil || t != json.Delim('{') {
		return Settings{}, Invalid
	}
	for d.More() {
		t, e := d.Token()
		k, ok := t.(string)
		if !ok || e != nil || allowed[k] == nil {
			return Settings{}, Invalid
		}
		delete(allowed, k)
		v, e := d.Token()
		if e != nil || v == nil {
			return Settings{}, Invalid
		}
		if k == "disabledRules" {
			if v != json.Delim('[') {
				return Settings{}, Invalid
			}
			for d.More() {
				x, e := d.Token()
				if _, ok := x.(string); !ok || e != nil {
					return Settings{}, Invalid
				}
			}
			if t, e := d.Token(); e != nil || t != json.Delim(']') {
				return Settings{}, Invalid
			}
		} else if _, nested := v.(json.Delim); nested {
			return Settings{}, Invalid
		}
	}
	if t, e := d.Token(); e != nil || t != json.Delim('}') || allowed["version"] != nil {
		return Settings{}, Invalid
	}
	if _, e := d.Token(); e != io.EOF || json.Unmarshal(data, &c) != nil || !c.Valid() {
		return Settings{}, Invalid
	}
	slices.Sort(c.Disabled)
	return c, nil
}
