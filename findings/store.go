// تدير حزمة findings هويات محلية محمية وتفصلها عن مواضع الاكتشاف.
package findings

import (
	"bytes"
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
	root *os.Root
	key  [32]byte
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
	f, err := s.root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return invalid
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if f.Close() != nil || err != nil {
		return invalid
	}
	return nil
}

func external(path string) bool {
	cwd, err := os.Getwd()
	return err == nil && outside(path, cwd)
}

func Init(path string) error {
	if !external(path) || filepath.Clean(path) != path || !safeDir(filepath.Dir(path)) || os.Mkdir(path, 0700) != nil {
		return invalid
	}
	r, err := os.OpenRoot(path)
	if err != nil {
		return invalid
	}
	s := Store{root: r}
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
	if !external(path) || !safeDir(path) {
		return nil, invalid
	}
	r, err := os.OpenRoot(path)
	if err != nil {
		return nil, invalid
	}
	s := &Store{root: r}
	ok := false
	defer func() {
		if !ok {
			s.Close()
		}
	}()
	dir, err := r.Open(".")
	if err != nil {
		return nil, invalid
	}
	defer dir.Close()
	if !private(dir, true) {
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
	if err != nil || !os.SameFile(info, actual) || !private(f, false) {
		return nil, invalid
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(data)) != info.Size() {
		return nil, invalid
	}
	return data, nil
}

type Baseline struct {
	Version string   `json:"version"`
	Scope   string   `json:"scope"`
	IDs     []string `json:"ids"`
	MAC     string   `json:"mac"`
}

func (s *Store) sign(b Baseline) string {
	b.MAC = ""
	data, _ := json.Marshal(b)
	return s.token("baseline", data)
}

func (s *Store) save(r Report) error {
	if !r.Complete {
		return invalid
	}
	b := Baseline{Version: "baseline-1", Scope: r.Scope, IDs: []string{}}
	for _, g := range r.Groups {
		if g.SecretID != "" {
			b.IDs = append(b.IDs, g.SecretID)
		}
	}
	slices.Sort(b.IDs)
	b.MAC = s.sign(b)
	data, err := json.Marshal(b)
	if err != nil || len(data) > 1<<20 {
		return invalid
	}
	return s.write("baseline.json", data)
}

func (s *Store) Load() (Baseline, error) {
	var b Baseline
	data, err := s.read("baseline.json", 1<<20)
	if err != nil || strict(data, &b) != nil || b.Version != "baseline-1" || !digest.MatchString(b.Scope) || b.IDs == nil || len(b.IDs) > 10000 || !hmac.Equal([]byte(s.sign(b)), []byte(b.MAC)) {
		return Baseline{}, invalid
	}
	for i, id := range b.IDs {
		if !digest.MatchString(id) || i > 0 && b.IDs[i-1] >= id {
			return Baseline{}, invalid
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
				case "version", "scope", "ids", "mac", "entries", "fingerprint", "locationId", "fileToken", "rule", "reason", "expires":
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
