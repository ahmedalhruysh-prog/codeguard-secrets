package findings

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/ahmedalhruysh-prog/codeguard-secrets/detectors"
	"github.com/ahmedalhruysh-prog/codeguard-secrets/discovery"
	"github.com/ahmedalhruysh-prog/codeguard-secrets/gitscan"
	"github.com/ahmedalhruysh-prog/codeguard-secrets/scan"
)

type Limits struct {
	MaxFiles   int      `json:"maxFiles"`
	MaxCommits int      `json:"maxCommits"`
	MaxFile    int64    `json:"maxFileBytes"`
	MaxTotal   int64    `json:"maxTotalBytes"`
	Disabled   []string `json:"disabledRules"`
}
type Options struct {
	MaxIdentities, MaxObjects, DecodeBytes int
	Limits                                 *Limits
	ExpectedMAC                            string
	Mode                                   string
	Workers, MaxFindings                   int
	Allowlist, RuleWide                    bool
}
type Exception struct {
	Fingerprint string `json:"fingerprint,omitempty"`
	LocationID  string `json:"locationId,omitempty"`
	Rule        string `json:"rule,omitempty"`
	FileToken   string `json:"fileToken,omitempty"`
	Reason      string `json:"reason"`
	Expires     string `json:"expires"`
}
type policy struct {
	Version string      `json:"version"`
	Scope   string      `json:"scope"`
	Entries []Exception `json:"entries"`
}
type Location struct {
	LocationStatus string `json:"locationStatus"`
	Source         string `json:"source"`
	Commit         string `json:"commit,omitempty"`
	File           int    `json:"fileId"`
	FileToken      string `json:"fileToken"`
	Line           int    `json:"line"`
	LocationID     string `json:"locationId"`
	scan.Classification
	Evidence  []scan.Classification `json:"evidence"`
	Exception int                   `json:"exception,omitempty"`
}
type Group struct {
	SecretID  string     `json:"secretId,omitempty"`
	Status    string     `json:"status"`
	Presence  string     `json:"presence"`
	Locations []Location `json:"locations"`
}
type Statistics struct {
	Files    int   `json:"files"`
	Commits  int   `json:"commits"`
	Objects  int   `json:"objects"`
	Bytes    int64 `json:"bytes"`
	Excluded int   `json:"excluded"`
}
type Report struct {
	Stats            Statistics     `json:"-"`
	AbsenceEvaluated bool           `json:"absenceEvaluated"`
	Coverage         string         `json:"coverage"`
	Version          string         `json:"version"`
	Scope            string         `json:"scope"`
	Mode             string         `json:"mode"`
	Complete         bool           `json:"complete"`
	Errors           map[string]int `json:"errors"`
	Raw              int            `json:"raw"`
	Unique           int            `json:"unique"`
	Occurrences      int            `json:"occurrences"`
	Unidentified     int            `json:"unidentified"`
	New              int            `json:"new"`
	Known            int            `json:"known"`
	Suppressed       int            `json:"suppressed"`
	Active           int            `json:"active"`
	Expired          int            `json:"expired"`
	Unobserved       []string       `json:"unobserved"`
	Groups           []Group        `json:"groups"`
}

var ruleID = regexp.MustCompile("^[a-z][a-z0-9-]{0,63}$")

func (s *Store) exceptions(scope string, wide bool, now time.Time) ([]Exception, int, error) {
	data, err := s.read("allowlist.json", 256<<10)
	var p policy
	if err != nil || strict(data, &p) != nil || p.Version != "allowlist-1" || p.Scope != scope || p.Entries == nil || len(p.Entries) > 512 {
		return nil, 0, invalid
	}
	expired := 0
	for i, x := range p.Entries {
		switch x.Reason {
		case "false-positive", "synthetic", "accepted-risk":
		default:
			return nil, 0, invalid
		}
		if x.Fingerprint != "" && !digest.MatchString(x.Fingerprint) || x.Rule != "" && !ruleID.MatchString(x.Rule) || x.FileToken != "" && !digest.MatchString(x.FileToken) {
			return nil, 0, invalid
		}
		if x.LocationID != "" && (x.Fingerprint == "" || !digest.MatchString(x.LocationID)) {
			return nil, 0, invalid
		}
		if x.Fingerprint == "" && (x.Rule == "" || !wide) {
			return nil, 0, invalid
		}
		expiry, err := time.Parse(time.DateOnly, x.Expires)
		if err != nil {
			return nil, 0, invalid
		}
		if !now.Before(expiry) {
			expired++
			p.Entries[i] = Exception{}
		}
	}
	return p.Entries, expired, nil
}

func exceptionIndex(list []Exception, id string, l Location) int {
	for i, x := range list {
		if x.Fingerprint == "" && l.LocationStatus != "previous" {
			continue
		}
		if x.Reason == "" || x.LocationID != "" && x.LocationID != l.LocationID || x.Fingerprint != "" && x.Fingerprint != id || x.FileToken != "" && x.FileToken != l.FileToken {
			continue
		}
		if x.Rule != "" {
			// لا يحجب استثناء قاعدة منفردة دليلاً من قاعدة أخرى.
			if slices.ContainsFunc(l.Evidence, func(c scan.Classification) bool { return c.Rule != x.Rule }) {
				continue
			}
		}
		return i + 1
	}
	return 0
}

type collector struct {
	positionMAC hash.Hash
	counts      map[string]int
	maxIDs      int
	*Report
	store           *Store
	seen            map[string]int
	known, bindings []string
	comparable      bool
	exceptions      []Exception
}

func (c *collector) add(f scan.Finding, source, commit, token string, file int) {
	proof := f.Proof
	if proof == nil || token == "" {
		c.Complete = false
		c.Errors["identity"]++
		return
	}
	id := proof.ID
	i, ok := c.seen[id]
	if !ok {
		if c.maxIDs > 0 && len(c.Groups) >= c.maxIDs {
			c.Complete = false
			c.Errors["identity"]++
			return
		}
		i = len(c.Groups)
		g := Group{SecretID: id, Status: "observed", Presence: "unknown"}
		if count := c.counts[id]; count > 1 && id != "" {
			g.Locations = make([]Location, 0, count)
		}
		if id == "" {
			c.Unidentified++
			g.Status = "unidentified"
		} else {
			c.Unique++
			c.seen[id] = i
			if c.known != nil {
				if _, found := slices.BinarySearch(c.known, id); found {
					g.Status = "known"
					c.Known++
				} else {
					g.Status = "new"
					c.New++
				}
			}
		}
		c.Groups = append(c.Groups, g)
	}
	g := &c.Groups[i]
	if source != "history" {
		g.Presence = "current"
	}
	origin := source
	if source == "head" {
		origin = "history"
	}
	position := strings.Join([]string{origin, commit, token, f.Fingerprint}, "\x00")
	loc := Location{Source: source, Commit: commit, File: file, FileToken: token, Line: f.Line,
		LocationID:     c.positionID(position),
		Classification: scan.Classification{Rule: f.Rule, Severity: f.Severity, Confidence: f.Confidence}, Evidence: proof.Evidence}
	loc.LocationStatus = "unknown"
	if g.Status == "known" && c.comparable {
		loc.LocationStatus = "new"
		if _, ok := slices.BinarySearch(c.bindings, c.store.binding(id, loc.LocationID)); ok {
			loc.LocationStatus = "previous"
		}
	}
	// لا يخفي الاستثناء التلقائي أي تغيير في المقارنة.
	if c.known == nil || loc.LocationStatus == "previous" {
		loc.Exception = exceptionIndex(c.exceptions, id, loc)
	}
	if loc.Exception != 0 {
		c.Suppressed++
	} else if loc.LocationStatus != "previous" {
		c.Active++
	}
	c.Raw += len(proof.Evidence)
	c.Occurrences++
	g.Locations = append(g.Locations, loc)
}

func (c *collector) coverage(source string, complete bool, failures map[string]int) {
	if !complete {
		c.Complete = false
	}
	for reason, count := range failures {
		c.Errors[source+"."+reason] += count
	}
}

// Run يعتمد على جذر العمل الحالي كي لا تُفسّر أسماء يزوّدها المشروع كمسارات تحكم.
func (s *Store) Run(ctx context.Context, action string, o Options) (Report, error) {
	if o.DecodeBytes == 0 {
		o.DecodeBytes = detectors.DecodeBytes
	}
	if o.MaxObjects == 0 {
		o.MaxObjects = 100000
	}
	if o.MaxIdentities == 0 {
		o.MaxIdentities = scan.MaxFindings
	}
	if o.MaxIdentities < 1 || o.MaxIdentities > scan.MaxFindings || o.MaxObjects < 1 || o.MaxObjects > 100000 || o.DecodeBytes < 1 || o.DecodeBytes > detectors.DecodeBytes {
		return Report{}, invalid
	}
	root, err := os.Getwd()
	if s.root == nil && (action != "scan" || o.Allowlist) {
		return Report{}, invalid
	}
	if s.root != nil && (!s.valid() || !outside(s.root.Name(), root)) {
		return Report{}, invalid
	}
	if err != nil || !safeDir(root) || o.MaxFindings < 1 || o.MaxFindings > scan.MaxFindings || o.Workers < 1 || o.Workers > 8 || o.RuleWide && !o.Allowlist {
		return Report{}, invalid
	}
	if o.Mode != "worktree" && o.Mode != "git" && o.Mode != "both" {
		return Report{}, invalid
	}
	if action == "create" && o.Allowlist {
		return Report{}, invalid
	}
	if action != "scan" && action != "create" && action != "compare" {
		return Report{}, invalid
	}
	// يرتبط النطاق بسياسة القواعد والجذر والمصدر. لا يغيّر عدد العمال مجموعة الملفات.
	rootIdentity, err := rootID()
	if err != nil {
		return Report{}, invalid
	}
	scope := s.token("scope", []byte("detectors-1\x00"+o.Mode+"\x00"+filepath.Clean(root)+"\x00"+rootIdentity))
	r := Report{Version: "findings-2", Scope: scope, Mode: o.Mode, Complete: true, Errors: map[string]int{}, Groups: []Group{}, Unobserved: []string{}}
	c := collector{maxIDs: o.MaxIdentities, Report: &r, store: s, seen: map[string]int{}}
	var previous Baseline
	if o.ExpectedMAC != "" && action != "compare" {
		return Report{}, invalid
	}
	if action == "compare" {
		b, e := s.Load()
		if e != nil || b.Scope != scope || !b.Matches(o.ExpectedMAC) {
			return Report{}, invalid
		}
		previous = b
		c.known = b.IDs
		c.bindings = b.Bindings
	}
	if o.Allowlist {
		c.exceptions, r.Expired, err = s.exceptions(scope, o.RuleWide, time.Now().UTC())
		if err != nil {
			return Report{}, invalid
		}
	}
	coverage := sha256.New()
	fmt.Fprintf(coverage, "%s/%s/%d/%d/%d/%d/", policyRevision, o.Mode, o.MaxFindings, o.DecodeBytes, o.MaxIdentities, o.MaxObjects)
	excluded := false
	c.comparable = previous.Version == "baseline-2"
	var disabled []string
	if l := o.Limits; l != nil {
		disabled = l.Disabled
		fmt.Fprintf(coverage, "%d/%d/%d/%d/%v/", l.MaxFiles, l.MaxCommits, l.MaxFile, l.MaxTotal, disabled)
	}
	engine := detectors.SelectedBudget(derive(s.key, "secret", nil), disabled, o.DecodeBytes)
	fileToken := func(p []byte) string { return s.token("file", p) }
	if o.Mode != "git" {
		dir, e := discovery.Open(".")
		if e != nil {
			return Report{}, invalid
		}
		defer dir.Close()
		files := map[int]string{}
		d := discovery.Defaults()
		if l := o.Limits; l != nil {
			d.MaxFiles = l.MaxFiles
			d.MaxFile = l.MaxFile
			d.MaxTotal = l.MaxTotal
		}
		d.Workers = o.Workers
		d.MaxFindings = o.MaxFindings
		d.NoCodeguardIgnore = true
		d.OnFile = func(i int, p string) { files[i] = fileToken([]byte(p)) }
		tree, e := discovery.Scan(ctx, dir, engine, d)
		if e != nil {
			return Report{}, invalid
		}
		c.coverage("worktree", tree.Complete, tree.Errors)
		r.Stats.Files = tree.Scanned
		r.Stats.Bytes = tree.Read
		r.Stats.Excluded = tree.Excluded
		excluded = tree.Excluded > tree.Reasons["git"]
		// نحجز مواضع الهوية مرة واحدة، ولا ننشئ خريطة إضافية للعينات الصغيرة.
		if len(tree.Findings) >= 256 {
			c.counts = make(map[string]int)
			for _, x := range tree.Findings {
				if x.Proof != nil && (len(c.counts) < o.MaxIdentities || c.counts[x.Proof.ID] != 0) {
					c.counts[x.Proof.ID]++
				}
			}
		}
		for _, x := range tree.Findings {
			c.add(x.Finding, "worktree", "", files[x.File], x.File)
		}
		c.counts = nil
	}
	if o.Mode != "worktree" {
		d := gitscan.Defaults()
		d.MaxObjects = o.MaxObjects
		if l := o.Limits; l != nil {
			d.MaxCommits = l.MaxCommits
			d.MaxFile = l.MaxFile
			d.MaxTotal = l.MaxTotal
		}
		d.All = true
		d.OnCommit = func(id string) { fmt.Fprintln(coverage, id) }
		d.FileToken = fileToken
		d.Workers = o.Workers
		d.MaxFindings = max(1, o.MaxFindings-r.Occurrences)
		history := gitscan.Scan(ctx, root, engine, d)
		c.coverage("git", history.Complete, history.Errors)
		r.Stats.Commits = history.Commits
		r.Stats.Objects = history.Objects
		r.Stats.Bytes += history.ReadBytes
		for _, n := range history.Excluded {
			r.Stats.Excluded += n
		}
		excluded = excluded || len(history.Excluded) > 0

		for _, x := range history.Findings {
			if r.Occurrences >= o.MaxFindings {
				r.Complete = false
				r.Errors["git.findings"]++
				break
			}
			source := "history"
			if x.Commit == history.Head {
				source = "head"
			}
			c.add(x.Finding, source, x.Commit, x.FileToken, x.File)
		}
	}
	fmt.Fprint(coverage, excluded)
	r.Coverage = s.token("coverage", coverage.Sum(nil))
	r.AbsenceEvaluated = r.Complete && !excluded && previous.Coverage == r.Coverage

	if now, e := rootID(); e != nil || now != rootIdentity || s.root != nil && !s.valid() {
		return Report{}, invalid
	}
	if action == "compare" {
		if b, e := s.Load(); e != nil || b.MAC != previous.MAC {
			return Report{}, invalid
		}
	}
	if o.Allowlist {
		list, n, e := s.exceptions(scope, o.RuleWide, time.Now().UTC())
		if e != nil || n != r.Expired || !slices.Equal(list, c.exceptions) {
			return Report{}, invalid
		}
	}
	if ctx.Err() != nil {
		r.Complete = false
		r.Errors["cancelled"]++
	}
	r.AbsenceEvaluated = r.AbsenceEvaluated && r.Complete
	if r.Complete {
		for i, g := range r.Groups {
			if g.Presence == "unknown" && g.SecretID != "" {
				r.Groups[i].Presence = "historical"
			}
		}
		if r.AbsenceEvaluated {
			for _, id := range c.known {
				if _, ok := c.seen[id]; !ok {
					r.Unobserved = append(r.Unobserved, id)
				}
			}
		}
		if action == "create" && s.save(r) != nil {
			return Report{}, invalid
		}
	}
	return r, nil
}

// يستخدم المنسق وحده هذا السياق خلال فحص واحد. لا نعبر به بين المفاتيح أو الفحوص.
func (c *collector) positionID(position string) string {
	if c.positionMAC == nil {
		c.positionMAC = hmac.New(sha256.New, c.store.key[:])
	}
	h := c.positionMAC
	h.Reset()
	h.Write([]byte("codeguard-v1\x00position\x00"))
	h.Write([]byte(position))
	var sum [32]byte
	return hex.EncodeToString(h.Sum(sum[:0]))
}
