package main

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// FilterSettings is the content filter configuration edited in the UI.
// It is rendered to /etc/mdweb/filter/policy.json for mdweb-filter.
type FilterSettings struct {
	Categories []string         `json:"categories"`
	Extensions []string         `json:"extensions"`
	MIME       []string         `json:"mime"`
	Schedules  []FilterSchedule `json:"schedules"`
	Groups     []FilterGroup    `json:"groups"`
}

type FilterSchedule struct {
	Days       []string `json:"days"`
	From       string   `json:"from"`
	To         string   `json:"to"`
	Categories []string `json:"categories"`
}

// FilterGroup maps networks/users to a policy: "default" or "unrestricted".
type FilterGroup struct {
	Name     string   `json:"name"`
	Networks []string `json:"networks"`
	Users    []string `json:"users"`
	Policy   string   `json:"policy"`
}

// Security categories blocked out of the box.
var defaultCategories = []string{"malware", "phishing", "cryptojacking", "ddos"}

// Shown when the category catalog has not been downloaded yet.
var fallbackCategories = []string{
	"adult", "agressif", "audio-video", "bitcoin", "chat", "cryptojacking", "dangerous_material", "dating",
	"ddos", "doh", "download", "drogue", "filehosting", "gambling", "games", "hacking", "malware", "mixed_adult",
	"phishing", "publicite", "redirector", "remote-control", "shopping", "shortener", "social_networks",
	"sports", "vpn", "warez", "webmail",
}

var dayNames = []string{"mon", "tue", "wed", "thu", "fri", "sat", "sun"}

func DefaultFilterSettings() *FilterSettings {
	return &FilterSettings{Categories: append([]string(nil), defaultCategories...)}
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

func validateGroup(g *FilterGroup, existing []FilterGroup) error {
	g.Name = strings.TrimSpace(g.Name)
	if !groupNameRe.MatchString(g.Name) {
		return fmt.Errorf("the group name must be 1-64 letters, digits, spaces, '.', '_' or '-'")
	}
	for _, e := range existing {
		if strings.EqualFold(e.Name, g.Name) {
			return fmt.Errorf("a group named %q already exists", g.Name)
		}
	}
	if g.Policy != "default" && g.Policy != "unrestricted" {
		return fmt.Errorf("unknown policy %q", g.Policy)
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
	if err := fn(f); err != nil {
		return err
	}
	s.policy.Filter = f
	return s.commitLocked()
}

// renderFilterLocked writes the policy file read by mdweb-filter.
func (s *Store) renderFilterLocked() error {
	f := s.policy.Filter
	if f == nil {
		f = DefaultFilterSettings()
	}
	type schedule struct {
		Days            []string `json:"days"`
		From            string   `json:"from"`
		To              string   `json:"to"`
		BlockCategories []string `json:"block_categories"`
	}
	type spec struct {
		Unrestricted    bool       `json:"unrestricted,omitempty"`
		BlockCategories []string   `json:"block_categories,omitempty"`
		BlockExtensions []string   `json:"block_extensions,omitempty"`
		BlockMIME       []string   `json:"block_mime,omitempty"`
		AllowDomains    []string   `json:"allow_domains,omitempty"`
		Schedules       []schedule `json:"schedules,omitempty"`
	}
	def := spec{BlockCategories: f.Categories, BlockExtensions: f.Extensions, BlockMIME: f.MIME, AllowDomains: s.policy.Allowed}
	for _, sc := range f.Schedules {
		def.Schedules = append(def.Schedules, schedule{Days: sc.Days, From: sc.From, To: sc.To, BlockCategories: sc.Categories})
	}
	out := map[string]any{
		"_comment": "GENERATED by mdweb-admin. Do not edit by hand.",
		"groups":   f.Groups,
		"policies": map[string]spec{"default": def, "unrestricted": {Unrestricted: true}},
	}
	if f.Groups == nil {
		out["groups"] = []FilterGroup{}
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
	UpdatedAt  time.Time      `json:"updated_at"`
	Categories []catalogEntry `json:"categories"`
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
