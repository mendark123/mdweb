package main

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// FilterSettings is the content filter configuration edited in the UI.
// It is rendered to /etc/mdweb/filter/policy.json for mdweb-filter.
type FilterSettings struct {
	// Filters (policies). "default" always exists and applies to clients
	// that match no group; "unrestricted" is built in and not stored here.
	Policies []FilterPolicy `json:"policies"`
	Groups   []FilterGroup  `json:"groups"`

	// Single-filter fields of earlier versions, read only to migrate them.
	Categories []string         `json:"categories,omitempty"`
	Extensions []string         `json:"extensions,omitempty"`
	MIME       []string         `json:"mime,omitempty"`
	Schedules  []FilterSchedule `json:"schedules,omitempty"`
}

// FilterPolicy is one named filter.
type FilterPolicy struct {
	ID          string           `json:"id"` // stable key, used by groups and mdweb-filter
	Name        string           `json:"name"`
	Description string           `json:"description,omitempty"`
	Categories  []string         `json:"categories"`
	Extensions  []string         `json:"extensions"`
	MIME        []string         `json:"mime"`
	Schedules   []FilterSchedule `json:"schedules"`
	Allowed     []string         `json:"allowed"` // only for this filter (the global list applies too)
	Blocked     []string         `json:"blocked"` // only for this filter

	// Content analysis of HTML pages (weighted phrases).
	ContentCategories []string `json:"content_categories,omitempty"`
	ContentThreshold  int      `json:"content_threshold,omitempty"`
	ContentPhrases    []string `json:"content_phrases,omitempty"`

	SafeSearch      bool   `json:"safe_search,omitempty"`      // Google, Bing, DuckDuckGo
	YouTubeRestrict string `json:"youtube_restrict,omitempty"` // "", "moderate", "strict"
}

// Built-in content analysis categories of mdweb-filter.
var contentCategoryList = []struct{ Name, Label, Hint string }{
	{"adult", "Adult content", "pornography, nudity, erotic"},
	{"gambling", "Gambling", "casinos, betting, slots"},
	{"drugs", "Drugs", "selling or promoting drugs"},
}

const defaultContentThreshold = 100

var phraseLineRe = regexp.MustCompile(`^-?[0-9]{1,4}\s+\S.*$`)

// cleanPhrases validates "weight phrase" lines.
func cleanPhrases(raw string) (out, bad []string) {
	for _, l := range strings.Split(raw, "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		f := strings.Fields(l)
		w, err := strconv.Atoi(f[0])
		if !phraseLineRe.MatchString(l) || err != nil || w == 0 || w < -1000 || w > 1000 || len(l) > 200 {
			bad = append(bad, l)
			continue
		}
		out = append(out, strings.Join(f, " "))
	}
	return out, bad
}

type FilterSchedule struct {
	Days       []string `json:"days"`
	From       string   `json:"from"`
	To         string   `json:"to"`
	Categories []string `json:"categories"`
}

// FilterGroup maps networks/users to a filter ID, or "unrestricted".
type FilterGroup struct {
	Name     string   `json:"name"`
	Networks []string `json:"networks"`
	Users    []string `json:"users"`
	Policy   string   `json:"policy"`
}

const (
	defaultPolicyID      = "default"
	unrestrictedPolicyID = "unrestricted"
)

// Security categories blocked out of the box.
var defaultCategories = []string{"malware", "phishing", "cryptojacking", "ddos", "scam"}

// Shown when the category catalog has not been downloaded yet.
var fallbackCategories = []string{
	"adult", "agressif", "audio-video", "bitcoin", "chat", "cryptojacking", "dangerous_material", "dating",
	"ddos", "doh", "download", "drogue", "filehosting", "gambling", "games", "hacking", "malware", "mixed_adult",
	"phishing", "publicite", "redirector", "remote-control", "shopping", "shortener", "social_networks",
	"sports", "vpn", "warez", "webmail", "scam", "bypass",
}

var dayNames = []string{"mon", "tue", "wed", "thu", "fri", "sat", "sun"}

func DefaultFilterSettings() *FilterSettings {
	return &FilterSettings{Policies: []FilterPolicy{{
		ID: defaultPolicyID, Name: "Default", Description: "Clients that match no group",
		Categories: append([]string(nil), defaultCategories...),
	}}}
}

// migrate turns the single-filter settings of earlier versions into the
// "default" filter. It returns true if something changed.
func (f *FilterSettings) migrate() bool {
	if f.Policy(defaultPolicyID) != nil {
		return false
	}
	def := FilterPolicy{ID: defaultPolicyID, Name: "Default", Description: "Clients that match no group",
		Categories: f.Categories, Extensions: f.Extensions, MIME: f.MIME, Schedules: f.Schedules}
	if def.Categories == nil && len(f.Policies) == 0 {
		def.Categories = append([]string(nil), defaultCategories...)
	}
	f.Policies = append([]FilterPolicy{def}, f.Policies...)
	f.Categories, f.Extensions, f.MIME, f.Schedules = nil, nil, nil, nil
	return true
}

// Policy returns the filter with the given ID, or nil.
func (f *FilterSettings) Policy(id string) *FilterPolicy {
	for i := range f.Policies {
		if f.Policies[i].ID == id {
			return &f.Policies[i]
		}
	}
	return nil
}

// GroupsUsing returns the names of the groups that use a filter.
func (f *FilterSettings) GroupsUsing(id string) []string {
	var out []string
	for _, g := range f.Groups {
		if g.Policy == id {
			out = append(out, g.Name)
		}
	}
	return out
}

var policyNameRe = regexp.MustCompile(`^[\pL\pN _.()-]{1,48}$`)

// newPolicyID builds a unique, URL-safe ID from a filter name.
func (f *FilterSettings) newPolicyID(name string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(name) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == 'ă' || r == 'â':
			b.WriteRune('a')
		case r == 'î':
			b.WriteRune('i')
		case r == 'ș' || r == 'ş':
			b.WriteRune('s')
		case r == 'ț' || r == 'ţ':
			b.WriteRune('t')
		default:
			if s := b.String(); s != "" && !strings.HasSuffix(s, "-") {
				b.WriteRune('-')
			}
		}
	}
	base := strings.Trim(b.String(), "-")
	if base == "" {
		base = "filter"
	}
	if len(base) > 32 {
		base = strings.Trim(base[:32], "-")
	}
	id := base
	for n := 2; id == defaultPolicyID || id == unrestrictedPolicyID || f.Policy(id) != nil; n++ {
		id = fmt.Sprintf("%s-%d", base, n)
	}
	return id
}

func validatePolicyName(name string, f *FilterSettings, selfID string) error {
	if !policyNameRe.MatchString(name) {
		return fmt.Errorf("the filter name must be 1-48 letters, digits, spaces or . _ ( ) -")
	}
	for _, p := range f.Policies {
		if p.ID != selfID && strings.EqualFold(p.Name, name) {
			return fmt.Errorf("a filter named %q already exists", name)
		}
	}
	if strings.EqualFold(name, unrestrictedPolicyID) {
		return fmt.Errorf("%q is reserved", name)
	}
	return nil
}

func (f *FilterSettings) Clone() *FilterSettings {
	if f == nil {
		return nil
	}
	b, _ := json.Marshal(f)
	var c FilterSettings
	json.Unmarshal(b, &c)
	return &c
}

var (
	categoryRe  = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	extensionRe = regexp.MustCompile(`^[a-z0-9]{1,10}$`)
	mimeRe      = regexp.MustCompile(`^[a-z0-9][a-z0-9!#$&^_.+-]*/([a-z0-9!#$&^_.+*-]*)$`)
	clockRe     = regexp.MustCompile(`^([01][0-9]|2[0-3]):[0-5][0-9]$`)
	groupNameRe = regexp.MustCompile(`^[\pL\pN _.-]{1,64}$`)
)

// cleanList splits user input (lines, commas, spaces), lowercases and de-duplicates it.
func cleanList(raw string, valid func(string) bool, prep func(string) string) (out, rejected []string) {
	seen := map[string]bool{}
	for _, v := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == '\n' || r == '\r' || r == ',' || r == ' ' || r == '\t' || r == ';'
	}) {
		v = strings.ToLower(strings.TrimSpace(v))
		if prep != nil {
			v = prep(v)
		}
		if v == "" || seen[v] {
			continue
		}
		if !valid(v) {
			rejected = append(rejected, v)
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	sort.Strings(out)
	return out, rejected
}

func validCategory(c string) bool { return categoryRe.MatchString(c) }

func validateSchedule(sc FilterSchedule) error {
	if len(sc.Days) == 0 {
		return fmt.Errorf("choose at least one day")
	}
	for _, d := range sc.Days {
		ok := false
		for _, n := range dayNames {
			ok = ok || d == n
		}
		if !ok {
			return fmt.Errorf("unknown day %q", d)
		}
	}
	if !clockRe.MatchString(sc.From) || !clockRe.MatchString(sc.To) {
		return fmt.Errorf("times must be HH:MM")
	}
	if sc.From == sc.To {
		return fmt.Errorf("the start and end times must differ")
	}
	if len(sc.Categories) == 0 {
		return fmt.Errorf("choose at least one category")
	}
	for _, c := range sc.Categories {
		if !validCategory(c) {
			return fmt.Errorf("invalid category %q", c)
		}
	}
	return nil
}

// normalizeNetwork accepts "10.0.0.5", "10.0.0.0/24" or IPv6, and returns canonical CIDR.
func normalizeNetwork(n string) (string, bool) {
	n = strings.TrimSpace(n)
	if n == "" {
		return "", false
	}
	if !strings.Contains(n, "/") {
		ip := net.ParseIP(n)
		if ip == nil {
			return "", false
		}
		if ip.To4() != nil {
			return ip.String() + "/32", true
		}
		return ip.String() + "/128", true
	}
	_, ipn, err := net.ParseCIDR(n)
	if err != nil {
		return "", false
	}
	return ipn.String(), true
}

func validateGroup(g *FilterGroup, f *FilterSettings) error {
	existing := f.Groups
	g.Name = strings.TrimSpace(g.Name)
	if !groupNameRe.MatchString(g.Name) {
		return fmt.Errorf("the group name must be 1-64 letters, digits, spaces, '.', '_' or '-'")
	}
	for _, e := range existing {
		if strings.EqualFold(e.Name, g.Name) {
			return fmt.Errorf("a group named %q already exists", g.Name)
		}
	}
	if g.Policy != unrestrictedPolicyID && f.Policy(g.Policy) == nil {
		return fmt.Errorf("unknown filter %q", g.Policy)
	}
	if len(g.Networks) == 0 && len(g.Users) == 0 {
		return fmt.Errorf("add at least one network or user")
	}
	return nil
}

// UpdateFilter applies fn to a copy of the filter settings and commits it.
func (s *Store) UpdateFilter(fn func(f *FilterSettings) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	f := s.policy.Filter.Clone()
	if f == nil {
		f = DefaultFilterSettings()
	}
	f.migrate()
	if err := fn(f); err != nil {
		return err
	}
	s.policy.Filter = f
	return s.commitLocked()
}

// renderFilterLocked writes the policy file read by mdweb-filter.
func (s *Store) renderFilterLocked() error {
	f := s.policy.Filter.Clone()
	if f == nil {
		f = DefaultFilterSettings()
	}
	f.migrate()
	type schedule struct {
		Days            []string `json:"days"`
		From            string   `json:"from"`
		To              string   `json:"to"`
		BlockCategories []string `json:"block_categories"`
	}
	type spec struct {
		Name            string     `json:"name,omitempty"`
		Unrestricted    bool       `json:"unrestricted,omitempty"`
		BlockCategories []string   `json:"block_categories,omitempty"`
		BlockExtensions []string   `json:"block_extensions,omitempty"`
		BlockMIME       []string   `json:"block_mime,omitempty"`
		AllowDomains    []string   `json:"allow_domains,omitempty"`
		BlockDomains    []string   `json:"block_domains,omitempty"`
		Schedules       []schedule `json:"schedules,omitempty"`

		ContentCategories []string `json:"content_categories,omitempty"`
		ContentThreshold  int      `json:"content_threshold,omitempty"`
		ContentPhrases    []string `json:"content_phrases,omitempty"`

		SafeSearch      bool   `json:"safe_search,omitempty"`
		YouTubeRestrict string `json:"youtube_restrict,omitempty"`
	}
	policies := map[string]spec{unrestrictedPolicyID: {Name: "Unrestricted", Unrestricted: true}}
	for _, p := range f.Policies {
		sp := spec{Name: p.Name, BlockCategories: p.Categories, BlockExtensions: p.Extensions, BlockMIME: p.MIME,
			AllowDomains:      normalizeList(append(append([]string(nil), s.policy.Allowed...), p.Allowed...)),
			BlockDomains:      p.Blocked,
			ContentCategories: p.ContentCategories, ContentThreshold: p.ContentThreshold, ContentPhrases: p.ContentPhrases,
			SafeSearch: p.SafeSearch, YouTubeRestrict: p.YouTubeRestrict}
		for _, sc := range p.Schedules {
			sp.Schedules = append(sp.Schedules, schedule{Days: sc.Days, From: sc.From, To: sc.To, BlockCategories: sc.Categories})
		}
		policies[p.ID] = sp
	}
	groups := f.Groups
	if groups == nil {
		groups = []FilterGroup{}
	}
	out := map[string]any{
		"_comment": "GENERATED by mdweb-admin. Do not edit by hand.",
		"groups":   groups,
		"policies": policies,
	}
	b, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(s.filterDir, 0o755); err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(s.filterDir, "policy.json"), b, 0o644)
}

// --- Category catalog (written by mdweb-filter) -------------------------------------

type catalogEntry struct {
	Name    string `json:"name"`
	Label   string `json:"label"`
	Domains int    `json:"domains"`
}

type catalog struct {
	UpdatedAt  time.Time       `json:"updated_at"`
	Categories []catalogEntry  `json:"categories"`
	Sources    []catalogSource `json:"sources"`
}

type catalogSource struct {
	ID        string    `json:"id"`
	Domains   int       `json:"domains"`
	UpdatedAt time.Time `json:"updated_at"`
	Error     string    `json:"error"`
}

func loadCatalog(p string) (*catalog, bool) {
	b, err := os.ReadFile(p)
	if err == nil {
		var c catalog
		if json.Unmarshal(b, &c) == nil && len(c.Categories) > 0 {
			return &c, true
		}
	}
	c := &catalog{}
	for _, n := range fallbackCategories {
		c.Categories = append(c.Categories, catalogEntry{Name: n, Label: strings.ReplaceAll(n, "_", " ")})
	}
	return c, false
}

// --- Filter block log (written by mdweb-filter) -----------------------------------------

type FilterBlock struct {
	Time     time.Time `json:"time"`
	Client   string    `json:"client"`
	User     string    `json:"user"`
	URL      string    `json:"url"`
	Kind     string    `json:"kind"`
	Category string    `json:"category"`
	Reason   string    `json:"reason"`
	Group    string    `json:"group"`
	Policy   string    `json:"policy"`
}

// tailFilterLogs merges the web filter and DNS block page logs, newest first.
func tailFilterLogs(paths []string, maxBytes int64, query string, limit int) ([]FilterBlock, error) {
	var all []FilterBlock
	var firstErr error
	ok := false
	for _, p := range paths {
		e, err := tailFilterLog(p, maxBytes, query, limit)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		ok = true
		all = append(all, e...)
	}
	if !ok {
		return nil, firstErr
	}
	sort.SliceStable(all, func(i, j int) bool { return all[i].Time.After(all[j].Time) })
	if len(all) > limit {
		all = all[:limit]
	}
	return all, nil
}

func tailFilterLog(p string, maxBytes int64, query string, limit int) ([]FilterBlock, error) {
	lines, err := tailLines(p, maxBytes)
	if err != nil {
		return nil, err
	}
	query = strings.ToLower(strings.TrimSpace(query))
	var out []FilterBlock
	for i := len(lines) - 1; i >= 0 && len(out) < limit; i-- {
		var e FilterBlock
		if json.Unmarshal([]byte(lines[i]), &e) != nil || e.URL == "" {
			continue
		}
		if query != "" && !strings.Contains(strings.ToLower(e.Client+" "+e.User+" "+e.URL+" "+e.Category+" "+e.Group), query) {
			continue
		}
		out = append(out, e)
	}
	return out, nil
}
