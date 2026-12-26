// تدير حزمة findings هويات محلية محمية وتفصلها عن مواضع الاكتشاف.
package findings

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

var invalid = errors.New("تعذّر التحقق من مخزن النتائج أو توافق النطاق")
var digest = regexp.MustCompile("^[a-f0-9]{64}$")

type Store struct {
	root                 *os.Root
	parent, dir, keyFile os.FileInfo
	volume               string
	key                  [32]byte
}

func derive(key [32]byte, domain string, data []byte) [32]byte {
	h := hmac.New(sha256.New, key[:])
	h.Write([]byte("codeguard-v1\x00" + domain + "\x00"))
	h.Write(data)
	var result [32]byte
	h.Sum(result[:0])
	return result
}

func (s *Store) token(domain string, data []byte) string {
	sum := derive(s.key, domain, data)
	return hex.EncodeToString(sum[:])
}

// يجب أن يكون المسار مطلقاً ونظيفاً وألا يمر عبر رابط.
func safeDir(name string) bool {
	if !filepath.IsAbs(name) || filepath.Clean(name) != name || strings.HasPrefix(name, `\\`) {
		return false
	}
	for {
		fi, err := os.Lstat(name)
		if err != nil || !fi.IsDir() || linked(fi) {
			return false
		}
		parent := filepath.Dir(name)
		if parent == name {
			return true
		}
		name = parent
	}
}

func outside(path, project string) bool {
	for _, pair := range [][2]string{{project, path}, {path, project}} {
		rel, err := filepath.Rel(pair[0], pair[1])
		if err == nil && filepath.IsLocal(rel) {
			return false
		}
	}
	return true
}

func (s *Store) Close() {
	clear(s.key[:])
	s.root.Close()
}

func (s *Store) write(name string, data []byte) error {
	f, err := s.root.OpenFile(name, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return invalid
	}
	i, e := f.Stat()
	if e != nil || !private(f, false) || mount(f) != s.volume || !s.live() {
		f.Close()
		return invalid
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	now, e := s.root.Lstat(name)
	good := e == nil && os.SameFile(i, now) && private(f, false) && s.live()
	if f.Close() != nil || err != nil || !good {
		return invalid
	}
	return nil
}

func external(path string) bool {
	cwd, err := os.Getwd()
	return err == nil && outside(path, cwd)
}

// نفتح المخزن نسبةً إلى الأب المثبّت ونقارن المقبض بالمسار الحي قبل استخدامه.
func openDir(path string, create bool) (*Store, error) {
	parent := filepath.Dir(path)
	name := filepath.Base(path)
	if !external(path) || filepath.Clean(path) != path || !safeDir(parent) || !filepath.IsLocal(name) {
		return nil, invalid
	}
	pr, e := os.OpenRoot(parent)
	if e != nil {
		return nil, invalid
	}
	defer pr.Close()
	pf, e := pr.Open(".")
	if e != nil {
		return nil, invalid
	}
	defer pf.Close()
	pi, e := pf.Stat()
	if e != nil || !trustedParent(pf) || create && pr.Mkdir(name, 0700) != nil {
		return nil, invalid
	}
	di, e := pr.Lstat(name)
	if e != nil || linked(di) || !di.IsDir() {
		return nil, invalid
	}
	r, e := pr.OpenRoot(name)
	if e != nil {
		return nil, invalid
	}
	s := &Store{root: r, parent: pi, dir: di, volume: mount(pf)}
	if s.volume == "" || !s.live() {
		s.Close()
		return nil, invalid
	}
	return s, nil
}

func (s *Store) live() bool {
	path := s.root.Name()
	if !safeDir(path) || !external(path) {
		return false
	}
	for _, v := range []struct {
		path   string
		info   os.FileInfo
		parent bool
	}{{filepath.Dir(path), s.parent, true}, {path, s.dir, false}} {
		f, e := os.Open(v.path)
		if e != nil {
			return false
		}
		defer f.Close()
		i, e := f.Stat()
		if e != nil || !os.SameFile(i, v.info) || mount(f) != s.volume || v.parent && !trustedParent(f) || !v.parent && !private(f, true) {
			return false
		}
	}
	pinned, e := s.root.Stat(".")
	return e == nil && os.SameFile(pinned, s.dir)
}

func (s *Store) valid() bool {
	if !s.live() {
		return false
	}
	i, e := s.root.Lstat("key")
	if e != nil || !os.SameFile(i, s.keyFile) {
		return false
	}
	data, e := s.read("key", 4096)
	if e != nil {
		return false
	}
	defer clear(data)
	raw, e := protect(data, false)
	defer clear(raw)
	return e == nil && hmac.Equal(raw, s.key[:])
}

func Init(path string) error {
	s, err := openDir(path, true)
	if err != nil {
		return invalid
	}
	defer s.Close()
	rand.Read(s.key[:])
	data, err := protect(s.key[:], true)
	if err != nil {
		return invalid
	}
	defer clear(data)
	return s.write("key", data)
}

func Open(path string) (*Store, error) {
	s, err := openDir(path, false)
	if err != nil {
		return nil, invalid
	}
	ok := false
	defer func() {
		if !ok {
			s.Close()
		}
	}()
	s.keyFile, err = s.root.Lstat("key")
	if err != nil {
		return nil, invalid
	}
	data, err := s.read("key", 4096)
	if err != nil {
		return nil, invalid
	}
	defer clear(data)
	raw, err := protect(data, false)
	defer clear(raw)
	if err != nil || len(raw) != 32 {
		return nil, invalid
	}
	copy(s.key[:], raw)
	if !s.valid() {
		return nil, invalid
	}
	ok = true
	return s, nil
}

func (s *Store) read(name string, limit int64) ([]byte, error) {
	info, err := s.root.Lstat(name)
	if err != nil || !info.Mode().IsRegular() || linked(info) || info.Size() > limit {
		return nil, invalid
	}
	f, err := s.root.OpenFile(name, readFlags, 0)
	if err != nil {
		return nil, invalid
	}
	defer f.Close()
	actual, err := f.Stat()
	if err != nil || !os.SameFile(info, actual) || !private(f, false) || mount(f) != s.volume {
		return nil, invalid
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	end, e := s.root.Lstat(name)
	if err != nil || int64(len(data)) != info.Size() || e != nil || !os.SameFile(actual, end) || !end.ModTime().Equal(info.ModTime()) || end.Size() != info.Size() || !private(f, false) {
		return nil, invalid
	}
	return data, nil
}

type Baseline struct {
	Version  string   `json:"version"`
	Scope    string   `json:"scope"`
	IDs      []string `json:"ids"`
	Coverage string   `json:"coverage,omitempty"`
	Bindings []string `json:"bindings,omitempty"`
	MAC      string   `json:"mac"`
}

func (b Baseline) Matches(expected string) bool {
	return expected == "" || hmac.Equal([]byte(expected), []byte(b.MAC))
}
func (s *Store) binding(id, loc string) string {
	return s.token("binding", []byte(policyRevision+id+loc))
}

func (s *Store) sign(b Baseline) string {
	b.MAC = ""
	data, _ := json.Marshal(b)
	return s.token("baseline", data)
}

func (s *Store) save(r Report) error {
	if !r.Complete || !s.valid() {
		return invalid
	}
	b := Baseline{Version: "baseline-2", Coverage: r.Coverage, Scope: r.Scope, IDs: []string{}}
	for _, g := range r.Groups {
		if g.SecretID != "" {
			b.IDs = append(b.IDs, g.SecretID)
			for _, l := range g.Locations {
				b.Bindings = append(b.Bindings, s.binding(g.SecretID, l.LocationID))
			}
		}
	}
	slices.Sort(b.IDs)
	slices.Sort(b.Bindings)
	b.Bindings = slices.Compact(b.Bindings)
	b.MAC = s.sign(b)
	data, err := json.Marshal(b)
	if err != nil || len(data) > 2<<20 {
		return invalid
	}
	if s.write("baseline.json", data) != nil {
		return invalid
	}
	saved, err := s.Load()
	if err != nil || !saved.Matches(b.MAC) {
		return invalid
	}
	return nil
}

func (s *Store) Load() (Baseline, error) {
	if !s.valid() {
		return Baseline{}, invalid
	}
	var b Baseline
	data, err := s.read("baseline.json", 2<<20)
	if err != nil || strict(data, &b) != nil || !digest.MatchString(b.Scope) || b.IDs == nil || len(b.IDs) > 10000 || !hmac.Equal([]byte(s.sign(b)), []byte(b.MAC)) {
		return Baseline{}, invalid
	}
	switch b.Version {
	case "baseline-1":
		if b.Coverage != "" || b.Bindings != nil || len(data) > 1<<20 {
			return Baseline{}, invalid
		}
	case "baseline-2":
		if !digest.MatchString(b.Coverage) || len(b.Bindings) < len(b.IDs) || len(b.Bindings) > 10000 || len(b.IDs) == 0 && b.Bindings != nil {
			return Baseline{}, invalid
		}
	default:
		return Baseline{}, invalid
	}
	for _, items := range [][]string{b.IDs, b.Bindings} {
		for i, id := range items {
			if !digest.MatchString(id) || i > 0 && items[i-1] >= id {
				return Baseline{}, invalid
			}
		}
	}
	return b, nil
}

// نرفض تكرار المفاتيح والاختلاف في حالة الأحرف والحقول الزائدة والقيم الفارغة الصريحة.
func strict(data []byte, dst any) error {
	if !utf8.Valid(data) {
		return invalid
	}
	d := json.NewDecoder(bytes.NewReader(data))
	if checkValue(d, 0) != nil {
		return invalid
	}
	if _, err := d.Token(); err != io.EOF {
		return invalid
	}
	d = json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if d.Decode(dst) != nil {
		return invalid
	}
	return nil
}
func checkValue(d *json.Decoder, depth int) error {
	if depth > 4 {
		return invalid
	}
	v, err := d.Token()
	if err != nil || v == nil {
		return invalid
	}
	switch v {
	case json.Delim('{'), json.Delim('['):
		seen := map[string]bool{}
		for d.More() {
			if v == json.Delim('{') {
				t, err := d.Token()
				k, ok := t.(string)
				if !ok || err != nil || seen[k] {
					return invalid
				}
				switch k {
				case "coverage", "bindings", "version", "scope", "ids", "mac", "entries", "fingerprint", "locationId", "fileToken", "rule", "reason", "expires":
				default:
					return invalid
				}
				seen[k] = true
			}
			if checkValue(d, depth+1) != nil {
				return invalid
			}
		}
		_, err = d.Token()
		return err
	}
	if str, ok := v.(string); !ok || str == "" {
		return invalid
	}
	return nil
}

func Revision() string { return policyRevision }

// لا يُسمح للإعدادات باختيار مسارها أو تغيير المخزن.
func (s *Store) Config() ([]byte, error) {
	if !s.valid() {
		return nil, invalid
	}
	return s.read("config.json", 64<<10)
}

// يُنشأ مفتاح مؤقت لفحص واحد لا يقرأ ملفات التحكم ولا يكتبها.
func Transient(ctx context.Context, o Options) (Report, error) {
	if o.Allowlist || o.RuleWide || o.ExpectedMAC != "" {
		return Report{}, invalid
	}
	s := &Store{}
	rand.Read(s.key[:])
	defer clear(s.key[:])
	return s.Run(ctx, "scan", o)
}

// ينشئ قالب الإعدادات حصرياً في المخزن دون استبدال ملف قائم.
func (s *Store) InitConfig(data []byte) error {
	if len(data) > 64<<10 || !s.valid() {
		return invalid
	}
	return s.write("config.json", data)
}
